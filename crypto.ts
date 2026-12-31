/**
 * ZeroRail Edge — Pure Web Crypto Helpers (Zero npm dependencies)
 * Works identically in Cloudflare Workers, Deno, Bun, Node 20+, and browsers.
 */

const MAX_CLOCK_SKEW_SEC = 300;

export type LicenseTier = 'pro' | 'team';
export type LicenseEnv = 'test' | 'live';

export interface GraceLeasePayload {
  tier: LicenseTier;
  env: LicenseEnv;
  keyHint: string;
  instanceId: string;
  graceUntil: string;
}

function toHex(bytes: ArrayBuffer | Uint8Array): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, '0');
  return out;
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  return buf;
}

export async function sha256Hex(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
  return toHex(await crypto.subtle.digest('SHA-256', toArrayBuffer(data)));
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(enc.encode(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, toArrayBuffer(enc.encode(message)));
  return toHex(sig);
}

export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

export async function signStandardWebhook(
  eventId: string,
  timestampSec: number,
  rawBody: string,
  whsec: string
): Promise<string> {
  const keyBytes = fromBase64(whsec.replace(/^whsec_/, ''));
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signedBytes = new TextEncoder().encode(`${eventId}.${timestampSec}.${rawBody}`);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, toArrayBuffer(signedBytes)));
  return `v1,${toBase64(sig)}`;
}

export async function verifyStandardWebhook(
  rawBody: string,
  headers: Headers,
  whsec: string,
  nowSec = Math.floor(Date.now() / 1000),
  maxSkewSec = MAX_CLOCK_SKEW_SEC
): Promise<{ valid: boolean; reason?: string; eventId: string; timestampSec: number }> {
  if (!whsec || whsec.trim().length < 8) {
    return { valid: false, reason: 'missing_secret', eventId: '', timestampSec: 0 };
  }
  const eventId = (headers.get('webhook-id') ?? '').trim();
  const tsStr = (headers.get('webhook-timestamp') ?? '').trim();
  const sigHeader = (headers.get('webhook-signature') ?? '').trim();

  if (!eventId || !tsStr || !sigHeader) {
    return { valid: false, reason: 'missing_headers', eventId, timestampSec: 0 };
  }

  const ts = Number(tsStr);
  if (!Number.isInteger(ts) || Math.abs(nowSec - ts) > maxSkewSec) {
    return { valid: false, reason: 'timestamp_out_of_window', eventId, timestampSec: 0 };
  }

  let keyBytes: Uint8Array;
  try {
    keyBytes = fromBase64(whsec.replace(/^whsec_/, ''));
  } catch {
    return { valid: false, reason: 'invalid_secret_encoding', eventId, timestampSec: ts };
  }

  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const signedBytes = new TextEncoder().encode(`${eventId}.${tsStr}.${rawBody}`);

  // Supports rotated space-delimited headers: "v1,<b64> v1,<b64>"
  for (const part of sigHeader.split(/\s+/)) {
    const commaIdx = part.indexOf(',');
    if (commaIdx <= 0) continue;
    const version = part.slice(0, commaIdx);
    const b64Sig = part.slice(commaIdx + 1);
    if (version !== 'v1' || !b64Sig) continue;
    try {
      const sigBytes = fromBase64(b64Sig);
      const ok = await crypto.subtle.verify(
        'HMAC',
        key,
        toArrayBuffer(sigBytes),
        toArrayBuffer(signedBytes)
      );
      if (ok) return { valid: true, eventId, timestampSec: ts };
    } catch {
      continue;
    }
  }

  return { valid: false, reason: 'signature_mismatch', eventId, timestampSec: ts };
}

export async function generateLicenseKey(prefix: 'ZRTEST' | 'ZRLIVE'): Promise<string> {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const hex = toHex(bytes).toUpperCase();
  return `${prefix}-${hex.slice(0, 6)}-${hex.slice(6, 12)}-${hex.slice(12, 18)}-${hex.slice(18, 24)}`;
}

export async function hashLicenseKey(pepper: string, rawKey: string): Promise<string> {
  const normalized = rawKey.trim().toUpperCase();
  return hmacSha256Hex(pepper, normalized);
}

export function canonicalLeaseMessage(payload: GraceLeasePayload): string {
  return `${payload.tier}|${payload.env}|${payload.keyHint}|${payload.instanceId}|${payload.graceUntil}`;
}

export async function signGraceLease(pepper: string, payload: GraceLeasePayload): Promise<string> {
  return hmacSha256Hex(pepper, canonicalLeaseMessage(payload));
}

export async function verifyGraceLease(
  pepper: string,
  payload: GraceLeasePayload,
  signature: string,
  nowMs = Date.now()
): Promise<{ valid: boolean; reason?: string }> {
  const expiresMs = Date.parse(payload.graceUntil);
  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
    return { valid: false, reason: 'lease_expired' };
  }
  const expected = await signGraceLease(pepper, payload);
  if (!constantTimeEqual(expected, signature.trim().toLowerCase())) {
    return { valid: false, reason: 'signature_mismatch' };
  }
  return { valid: true };
}
