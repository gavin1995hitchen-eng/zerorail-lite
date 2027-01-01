#!/usr/bin/env node
/* global console, process, TextEncoder */
/**
 * ZeroRail Edge — ES256 (ECDSA P-256) Lease Signing Keypair Generator
 * Zero npm dependencies (Node 20+ native Web Crypto API).
 *
 * Matches the exact `zr-es256-<sha256_16>` key ID thumbprint formula in
 * `worker/crypto.ts:computeEcKid`. Never writes private keys to disk inside
 * the repository.
 *
 * Usage:
 *   node scripts/generate_es256_keypair.mjs
 *   node scripts/generate_es256_keypair.mjs --dry-check
 *   node scripts/generate_es256_keypair.mjs --private-only | npx wrangler secret put LEASE_SIGNING_PRIVATE_JWK
 *   node scripts/generate_es256_keypair.mjs --public-only
 */

import { webcrypto } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const subtle = globalThis.crypto?.subtle ?? webcrypto.subtle;

function toHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

function sanitizePublicJwk(jwk) {
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('Invalid EC P-256 public JWK');
  }
  // Allowlist public fields only — never expose d, key_ops, or ext.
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

async function computeEcKid(publicJwk) {
  const thumbprintInput = JSON.stringify({
    crv: publicJwk.crv,
    kty: publicJwk.kty,
    x: publicJwk.x,
    y: publicJwk.y,
  });
  const encoded = new TextEncoder().encode(thumbprintInput);
  const digest = await subtle.digest('SHA-256', encoded);
  const hex = toHex(digest);
  return `zr-es256-${hex.slice(0, 16)}`;
}

export async function generateEs256Keypair() {
  const pair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const rawPrivateJwk = await subtle.exportKey('jwk', pair.privateKey);
  const rawPublicJwk = await subtle.exportKey('jwk', pair.publicKey);
  const basePublic = sanitizePublicJwk(rawPublicJwk);
  const kid = await computeEcKid(basePublic);

  const publicKeyJwk = {
    ...basePublic,
    kid,
    alg: 'ES256',
    use: 'sig',
  };
  const privateJwk = {
    ...rawPrivateJwk,
    kid,
    alg: 'ES256',
    use: 'sig',
  };

  return { kid, privateJwk, publicKeyJwk };
}

function printInstructions() {
  console.error('');
  console.error('ZeroRail Edge ES256 keypair generated (NOT written to disk).');
  console.error('');
  console.error('Next steps:');
  console.error('  1. Store ONLY privateJwk as a Cloudflare Worker secret (never commit to git):');
  console.error('     node scripts/generate_es256_keypair.mjs --private-only | npx wrangler secret put LEASE_SIGNING_PRIVATE_JWK');
  console.error('     (Or copy the "privateJwk" JSON object from stdout into `npx wrangler secret put LEASE_SIGNING_PRIVATE_JWK`.)');
  console.error('  2. Embed or pin ONLY publicKeyJwk inside desktop, CLI, or browser clients,');
  console.error('     or fetch it at runtime from GET /api/license/public-key.');
  console.error('  3. Never expose `d`, `key_ops`, or `ext` to clients or commit private key files.');
  console.error('');
}

async function runDryCheck() {
  const { kid, privateJwk, publicKeyJwk } = await generateEs256Keypair();
  if (!/^zr-es256-[0-9a-f]{16}$/.test(kid)) {
    throw new Error(`Unexpected kid format: ${kid}`);
  }
  if ('d' in publicKeyJwk || 'key_ops' in publicKeyJwk || 'ext' in publicKeyJwk) {
    throw new Error('Public JWK leaked disallowed private/metadata fields');
  }
  if (typeof privateJwk.d !== 'string' || privateJwk.d.length < 32) {
    throw new Error('Private JWK is missing valid EC private scalar d');
  }

  const privKey = await subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const pubKey = await subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: publicKeyJwk.x, y: publicKeyJwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  const msg = new TextEncoder().encode(JSON.stringify({ v: 2, check: 'dry-check', kid }));
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privKey, msg);
  if (sig.byteLength !== 64) {
    throw new Error(`Expected 64-byte IEEE P1363 signature, got ${sig.byteLength}`);
  }
  const ok = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pubKey, sig, msg);
  if (!ok) {
    throw new Error('ES256 sign/verify roundtrip failed');
  }

  console.log(
    JSON.stringify({
      ok: true,
      dryCheck: true,
      alg: 'ES256',
      crv: 'P-256',
      kid,
      signatureBytes: sig.byteLength,
      publicKeyHasPrivateFields: false,
      privateKeyEmitted: false,
    })
  );
}

async function main() {
  const args = new Set(process.argv.slice(2));
  if (args.has('--help') || args.has('-h')) {
    console.log(
      [
        'Usage: node scripts/generate_es256_keypair.mjs [option]',
        '',
        'Options:',
        '  (default)       Print { kid, privateJwk, publicKeyJwk } JSON to stdout and instructions to stderr',
        '  --private-only  Print compact privateJwk JSON to stdout (pipe into wrangler secret put)',
        '  --public-only   Print publicKeyJwk JSON to stdout',
        '  --dry-check     Verify keygen, thumbprint formula, sanitization, and sign/verify without printing private key',
        '  --help          Show this help text',
      ].join('\n')
    );
    return;
  }

  if (args.has('--dry-check')) {
    await runDryCheck();
    return;
  }

  const material = await generateEs256Keypair();

  if (args.has('--private-only')) {
    process.stdout.write(`${JSON.stringify(material.privateJwk)}\n`);
    printInstructions();
    return;
  }

  if (args.has('--public-only')) {
    process.stdout.write(`${JSON.stringify(material.publicKeyJwk, null, 2)}\n`);
    return;
  }

  process.stdout.write(`${JSON.stringify(material, null, 2)}\n`);
  printInstructions();
}

const isEntrypoint = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isEntrypoint) {
  main().catch((err) => {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
