#!/usr/bin/env node
/* global console, process, TextEncoder, atob, btoa, crypto, fetch */
/**
 * ZeroRail Edge — Pure Web Crypto JavaScript Client & ES256 Offline Lease Verifier
 * Works in Node 20+, Deno, Bun, Cloudflare Workers, and modern browsers.
 * Zero npm dependencies.
 *
 * Run self-test:
 *   node examples/javascript/verify_license.mjs --self-test
 */

import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

function normalizeBaseUrl(baseUrl) {
  return String(baseUrl ?? '').trim().replace(/\/+$/, '');
}

function toHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, '0');
  return out;
}

function toBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(b64u) {
  if (typeof b64u !== 'string' || !/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new Error('Invalid base64url encoding');
  }
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Exact byte-for-byte match with `worker/crypto.ts:canonicalAsymmetricLeaseMessage`.
 */
export function canonicalAsymmetricLeaseMessage(payload) {
  return JSON.stringify({
    v: 2,
    alg: payload.alg,
    kid: payload.kid,
    tier: payload.tier,
    env: payload.env,
    keyHint: payload.keyHint,
    instanceId: payload.instanceId,
    issuedAt: payload.issuedAt,
    graceUntil: payload.graceUntil,
  });
}

/**
 * Strictly allowlists EC P-256 public JWK fields. Never exposes `d`, `key_ops`, or `ext`.
 */
export function sanitizePublicJwk(jwk) {
  if (!jwk || typeof jwk !== 'object') {
    throw new Error('Invalid EC P-256 public JWK');
  }
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('Invalid EC P-256 public JWK');
  }
  const clean = {
    kty: 'EC',
    crv: 'P-256',
    x: jwk.x,
    y: jwk.y,
  };
  if (typeof jwk.kid === 'string' && jwk.kid.trim().length > 0) {
    clean.kid = jwk.kid.trim();
  }
  if (jwk.alg === 'ES256') clean.alg = 'ES256';
  if (jwk.use === 'sig') clean.use = 'sig';
  return clean;
}

/**
 * Verifies a 72-hour ES256 offline lease using ONLY the public EC P-256 JWK.
 * Rejects unsupported alg, expired leases, invalid issuedAt, kid mismatch,
 * bad base64url encoding, non-64-byte signatures, and tampered payloads/keys.
 */
export async function verifyOfflineLease(publicKeyJwk, leasePayload, signatureB64u, nowMs = Date.now()) {
  if (!leasePayload || typeof leasePayload !== 'object') {
    return { valid: false, reason: 'invalid_payload' };
  }
  if (leasePayload.alg !== 'ES256') {
    return { valid: false, reason: 'unsupported_alg' };
  }
  const expiresMs = Date.parse(leasePayload.graceUntil);
  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
    return { valid: false, reason: 'lease_expired' };
  }
  const issuedMs = Date.parse(leasePayload.issuedAt);
  if (!Number.isFinite(issuedMs) || issuedMs > expiresMs) {
    return { valid: false, reason: 'invalid_issued_at' };
  }

  let cleanJwk;
  try {
    cleanJwk = sanitizePublicJwk(publicKeyJwk);
  } catch {
    return { valid: false, reason: 'invalid_public_key' };
  }

  if (cleanJwk.kid && cleanJwk.kid !== leasePayload.kid) {
    return { valid: false, reason: 'kid_mismatch' };
  }

  let sigBytes;
  try {
    sigBytes = fromBase64Url(String(signatureB64u ?? '').trim());
  } catch {
    return { valid: false, reason: 'invalid_signature_encoding' };
  }
  if (sigBytes.byteLength !== 64) {
    return { valid: false, reason: 'invalid_signature_length' };
  }

  try {
    const pubKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: cleanJwk.x, y: cleanJwk.y },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const msg = new TextEncoder().encode(canonicalAsymmetricLeaseMessage(leasePayload));
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      sigBytes,
      msg
    );
    return ok ? { valid: true } : { valid: false, reason: 'signature_mismatch' };
  } catch {
    return { valid: false, reason: 'verify_error' };
  }
}

async function requestJson(url, init, fetchImpl = fetch) {
  const res = await fetchImpl(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = { ok: false, error: `Non-JSON response (${res.status})` };
  }
  const retryAfter = res.headers.get('Retry-After');
  return {
    ok: res.ok,
    status: res.status,
    data,
    ...(retryAfter ? { retryAfterSec: Number(retryAfter) } : {}),
  };
}

export async function fetchPublicKey(baseUrl, options = {}) {
  const url = `${normalizeBaseUrl(baseUrl)}/api/license/public-key`;
  const res = await requestJson(url, { method: 'GET' }, options.fetch);
  if (res.ok && res.data?.publicKeyJwk) {
    res.data = {
      ...res.data,
      publicKeyJwk: sanitizePublicJwk(res.data.publicKeyJwk),
    };
  }
  return res;
}

export async function activateLicense(baseUrl, { licenseKey, instanceId, instanceName }, options = {}) {
  const url = `${normalizeBaseUrl(baseUrl)}/api/license/activate`;
  return requestJson(
    url,
    {
      method: 'POST',
      body: JSON.stringify({ licenseKey, instanceId, instanceName }),
    },
    options.fetch
  );
}

export async function validateLicense(baseUrl, { licenseKey, instanceId }, options = {}) {
  const url = `${normalizeBaseUrl(baseUrl)}/api/license/validate`;
  return requestJson(
    url,
    {
      method: 'POST',
      body: JSON.stringify({ licenseKey, instanceId }),
    },
    options.fetch
  );
}

export async function deactivateLicense(baseUrl, { licenseKey, instanceId }, options = {}) {
  const url = `${normalizeBaseUrl(baseUrl)}/api/license/deactivate`;
  return requestJson(
    url,
    {
      method: 'POST',
      body: JSON.stringify({ licenseKey, instanceId }),
    },
    options.fetch
  );
}

async function generateEphemeralPair() {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const rawPub = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const rawPriv = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const basePub = sanitizePublicJwk(rawPub);
  const thumbprintInput = JSON.stringify({
    crv: basePub.crv,
    kty: basePub.kty,
    x: basePub.x,
    y: basePub.y,
  });
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(thumbprintInput));
  const kid = `zr-es256-${toHex(digest).slice(0, 16)}`;
  return {
    kid,
    privateKey: pair.privateKey,
    privateJwk: { ...rawPriv, kid, alg: 'ES256', use: 'sig' },
    publicKeyJwk: { ...basePub, kid, alg: 'ES256', use: 'sig' },
  };
}

async function runSelfTest() {
  const pairA = await generateEphemeralPair();
  const pairB = await generateEphemeralPair();

  // Sanitization strips private scalar and extra Web Crypto metadata fields
  const sanitized = sanitizePublicJwk(pairA.privateJwk);
  assert.equal('d' in sanitized, false);
  assert.equal('key_ops' in sanitized, false);
  assert.equal('ext' in sanitized, false);
  assert.equal(sanitized.kid, pairA.kid);

  const nowMs = Date.now();
  const payload = {
    tier: 'pro',
    env: 'live',
    keyHint: 'ZRLIVE...9999',
    instanceId: 'workstation-1',
    issuedAt: new Date(nowMs).toISOString(),
    graceUntil: new Date(nowMs + 72 * 3600 * 1000).toISOString(),
    alg: 'ES256',
    kid: pairA.kid,
  };

  const canonical = canonicalAsymmetricLeaseMessage(payload);
  assert.equal(canonical.includes(': '), false, 'canonical JSON must not include extra whitespace');
  assert.equal(canonical.startsWith('{"v":2,"alg":"ES256","kid":'), true);

  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    pairA.privateKey,
    new TextEncoder().encode(canonical)
  );
  const sigBytes = new Uint8Array(sigBuf);
  assert.equal(sigBytes.byteLength, 64);
  const sigB64u = toBase64Url(sigBytes);

  // 1. Valid lease passes
  const validRes = await verifyOfflineLease(pairA.publicKeyJwk, payload, sigB64u, nowMs);
  assert.deepEqual(validRes, { valid: true });

  // 2. Expired lease fails
  const expiredRes = await verifyOfflineLease(
    pairA.publicKeyJwk,
    payload,
    sigB64u,
    Date.parse(payload.graceUntil) + 1000
  );
  assert.deepEqual(expiredRes, { valid: false, reason: 'lease_expired' });

  // 3. Tampered payload fails
  const tamperedRes = await verifyOfflineLease(
    pairA.publicKeyJwk,
    { ...payload, tier: 'team' },
    sigB64u,
    nowMs
  );
  assert.deepEqual(tamperedRes, { valid: false, reason: 'signature_mismatch' });

  // 4. Tampered signature byte fails
  const badSigBytes = new Uint8Array(sigBytes);
  badSigBytes[0] ^= 0xff;
  const tamperedSigRes = await verifyOfflineLease(
    pairA.publicKeyJwk,
    payload,
    toBase64Url(badSigBytes),
    nowMs
  );
  assert.deepEqual(tamperedSigRes, { valid: false, reason: 'signature_mismatch' });

  // 5. Wrong public key (matching kid stripped to force cryptographic check) fails
  const wrongKeyNoKid = {
    kty: pairB.publicKeyJwk.kty,
    crv: pairB.publicKeyJwk.crv,
    x: pairB.publicKeyJwk.x,
    y: pairB.publicKeyJwk.y,
  };
  const wrongKeyRes = await verifyOfflineLease(wrongKeyNoKid, payload, sigB64u, nowMs);
  assert.deepEqual(wrongKeyRes, { valid: false, reason: 'signature_mismatch' });

  // 6. Mismatched kid fails
  const wrongKidRes = await verifyOfflineLease(pairB.publicKeyJwk, payload, sigB64u, nowMs);
  assert.deepEqual(wrongKidRes, { valid: false, reason: 'kid_mismatch' });

  // 7. Bad signature length fails
  const shortSigRes = await verifyOfflineLease(
    pairA.publicKeyJwk,
    payload,
    toBase64Url(sigBytes.slice(0, 63)),
    nowMs
  );
  assert.deepEqual(shortSigRes, { valid: false, reason: 'invalid_signature_length' });

  // 8. issuedAt after graceUntil fails
  const badIssuedRes = await verifyOfflineLease(
    pairA.publicKeyJwk,
    { ...payload, issuedAt: new Date(Date.parse(payload.graceUntil) + 1000).toISOString() },
    sigB64u,
    nowMs
  );
  assert.deepEqual(badIssuedRes, { valid: false, reason: 'invalid_issued_at' });

  console.log(
    JSON.stringify({
      ok: true,
      selfTest: 'passed',
      checks: 8,
      alg: 'ES256',
      kid: pairA.kid,
    })
  );
}

const isEntrypoint = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isEntrypoint) {
  if (process.argv.includes('--self-test')) {
    runSelfTest().catch((err) => {
      console.error(`Self-test failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exitCode = 1;
    });
  } else {
    console.log('Usage: node examples/javascript/verify_license.mjs --self-test');
  }
}
