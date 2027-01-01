/**
 * ZeroRail Edge — Typed Client & ES256 Offline Lease Verifier (Zero dependencies)
 * Pure Web Crypto + fetch: works in Node 20+, Deno, Bun, Cloudflare Workers,
 * Electron, Tauri webviews, and modern browsers.
 */

export type LicenseTier = 'pro' | 'team';
export type LicenseEnv = 'test' | 'live';

export interface AsymmetricLeasePayload {
  tier: LicenseTier;
  env: LicenseEnv;
  keyHint: string;
  instanceId: string;
  issuedAt: string;
  graceUntil: string;
  alg: 'ES256';
  kid: string;
}

export interface PublicLeaseJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  kid?: string;
  alg?: 'ES256';
  use?: 'sig';
}

export type VerifyLeaseFailureReason =
  | 'invalid_payload'
  | 'unsupported_alg'
  | 'lease_expired'
  | 'invalid_issued_at'
  | 'invalid_public_key'
  | 'kid_mismatch'
  | 'invalid_signature_encoding'
  | 'invalid_signature_length'
  | 'signature_mismatch'
  | 'verify_error';

export interface VerifyLeaseResult {
  valid: boolean;
  reason?: VerifyLeaseFailureReason;
}

export interface ApiResult<T> {
  ok: boolean;
  status: number;
  data: T;
  retryAfterSec?: number;
}

export interface PublicKeyResponse {
  ok: boolean;
  alg?: 'ES256';
  kid?: string;
  publicKeyJwk?: PublicLeaseJwk;
  error?: string;
}

export interface LicenseResponse {
  ok: boolean;
  valid?: boolean;
  status?: 'active' | 'expired' | 'revoked';
  tier?: LicenseTier;
  env?: LicenseEnv;
  keyHint?: string;
  instanceId?: string;
  seatRegistered?: boolean;
  seatsUsed?: number;
  maxSeats?: number;
  issuedAt?: string;
  graceUntil?: string;
  leaseAlg?: 'ES256';
  leasePayload?: AsymmetricLeasePayload;
  signature?: string;
  publicKeyJwk?: PublicLeaseJwk;
  source?: 'd1_local' | 'gumroad' | 'polar';
  error?: string;
}

export interface DeactivateResponse {
  ok: boolean;
  deactivated?: boolean;
  instanceId?: string;
  seatsUsed?: number;
  maxSeats?: number;
  error?: string;
}

export interface ZeroRailClientOptions {
  baseUrl: string;
  fetchImpl?: typeof fetch;
  pinnedPublicKeyJwk?: PublicLeaseJwk;
}

export interface CachedLeaseRecord {
  leasePayload: AsymmetricLeasePayload;
  signature: string;
  publicKeyJwk: PublicLeaseJwk;
}

export interface LeaseCacheStorage {
  get(): Promise<CachedLeaseRecord | null> | CachedLeaseRecord | null;
  set(record: CachedLeaseRecord): Promise<void> | void;
  remove(): Promise<void> | void;
}

export interface CachedLeaseVerifierOptions {
  client: ZeroRailClient;
  storage?: LeaseCacheStorage;
  pinnedPublicKeyJwk?: PublicLeaseJwk;
  now?: () => number;
}

export interface CachedLeaseCheckResult {
  valid: boolean;
  source: 'cache' | 'network' | 'none';
  reason?: string;
  status?: number;
  payload?: AsymmetricLeasePayload;
}

export interface CachedLeaseVerifier {
  check(params: { licenseKey: string; instanceId: string; forceRefresh?: boolean }): Promise<CachedLeaseCheckResult>;
  clear(): Promise<void>;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  return buf;
}

function fromBase64Url(b64u: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new Error('Invalid base64url encoding');
  }
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function normalizeBaseUrl(baseUrl: string): string {
  return baseUrl.trim().replace(/\/+$/, '');
}

/**
 * Exact byte-for-byte match with `worker/crypto.ts:canonicalAsymmetricLeaseMessage`.
 */
export function canonicalAsymmetricLeaseMessage(payload: AsymmetricLeasePayload): string {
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
export function sanitizePublicJwk(jwk: JsonWebKey | PublicLeaseJwk): PublicLeaseJwk {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('Invalid EC P-256 public JWK');
  }
  const clean: PublicLeaseJwk = {
    kty: 'EC',
    crv: 'P-256',
    x: jwk.x,
    y: jwk.y,
  };
  const withMeta = jwk as JsonWebKey & { kid?: unknown };
  if (typeof withMeta.kid === 'string' && withMeta.kid.trim().length > 0) {
    clean.kid = withMeta.kid.trim();
  }
  if (jwk.alg === 'ES256') clean.alg = 'ES256';
  if (jwk.use === 'sig') clean.use = 'sig';
  return clean;
}

/**
 * Verifies an ES256-signed 72-hour offline grace lease using ONLY the public JWK.
 */
export async function verifyOfflineLease(
  publicKeyJwk: JsonWebKey | PublicLeaseJwk,
  payload: AsymmetricLeasePayload,
  signatureB64u: string,
  nowMs = Date.now()
): Promise<VerifyLeaseResult> {
  if (!payload || typeof payload !== 'object') {
    return { valid: false, reason: 'invalid_payload' };
  }
  if (payload.alg !== 'ES256') {
    return { valid: false, reason: 'unsupported_alg' };
  }
  const expiresMs = Date.parse(payload.graceUntil);
  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
    return { valid: false, reason: 'lease_expired' };
  }
  const issuedMs = Date.parse(payload.issuedAt);
  if (!Number.isFinite(issuedMs) || issuedMs > expiresMs) {
    return { valid: false, reason: 'invalid_issued_at' };
  }

  let cleanJwk: PublicLeaseJwk;
  try {
    cleanJwk = sanitizePublicJwk(publicKeyJwk);
  } catch {
    return { valid: false, reason: 'invalid_public_key' };
  }

  if (cleanJwk.kid && cleanJwk.kid !== payload.kid) {
    return { valid: false, reason: 'kid_mismatch' };
  }

  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(signatureB64u.trim());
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
    const msg = new TextEncoder().encode(canonicalAsymmetricLeaseMessage(payload));
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      toArrayBuffer(sigBytes),
      toArrayBuffer(msg)
    );
    return ok ? { valid: true } : { valid: false, reason: 'signature_mismatch' };
  } catch {
    return { valid: false, reason: 'verify_error' };
  }
}

export class ZeroRailClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private cachedPublicKey: PublicLeaseJwk | null;

  constructor(options: ZeroRailClientOptions) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.cachedPublicKey = options.pinnedPublicKeyJwk
      ? sanitizePublicJwk(options.pinnedPublicKeyJwk)
      : null;
  }

  private async requestJson<T>(path: string, init: RequestInit): Promise<ApiResult<T>> {
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
    let data: T;
    try {
      data = (await res.json()) as T;
    } catch {
      data = { ok: false, error: `Non-JSON response (${res.status})` } as unknown as T;
    }
    const retryHeader = res.headers.get('Retry-After');
    const retryAfterSec = retryHeader ? Number(retryHeader) : undefined;
    return {
      ok: res.ok,
      status: res.status,
      data,
      ...(typeof retryAfterSec === 'number' && Number.isFinite(retryAfterSec) ? { retryAfterSec } : {}),
    };
  }

  async getPublicKey(forceRefresh = false): Promise<ApiResult<PublicKeyResponse>> {
    if (!forceRefresh && this.cachedPublicKey) {
      return {
        ok: true,
        status: 200,
        data: {
          ok: true,
          alg: 'ES256',
          kid: this.cachedPublicKey.kid,
          publicKeyJwk: this.cachedPublicKey,
        },
      };
    }
    const res = await this.requestJson<PublicKeyResponse>('/api/license/public-key', {
      method: 'GET',
    });
    if (res.ok && res.data.publicKeyJwk) {
      const clean = sanitizePublicJwk(res.data.publicKeyJwk);
      this.cachedPublicKey = clean;
      return {
        ...res,
        data: { ...res.data, publicKeyJwk: clean },
      };
    }
    return res;
  }

  activate(params: {
    licenseKey: string;
    instanceId: string;
    instanceName?: string;
  }): Promise<ApiResult<LicenseResponse>> {
    return this.requestJson<LicenseResponse>('/api/license/activate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  validate(params: {
    licenseKey: string;
    instanceId: string;
  }): Promise<ApiResult<LicenseResponse>> {
    return this.requestJson<LicenseResponse>('/api/license/validate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  deactivate(params: {
    licenseKey: string;
    instanceId: string;
  }): Promise<ApiResult<DeactivateResponse>> {
    return this.requestJson<DeactivateResponse>('/api/license/deactivate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async verifyOffline(
    payload: AsymmetricLeasePayload,
    signatureB64u: string,
    options: { publicKeyJwk?: JsonWebKey | PublicLeaseJwk; nowMs?: number } = {}
  ): Promise<VerifyLeaseResult> {
    const key = options.publicKeyJwk ?? this.cachedPublicKey;
    if (!key) {
      return { valid: false, reason: 'invalid_public_key' };
    }
    return verifyOfflineLease(key, payload, signatureB64u, options.nowMs);
  }
}

function createMemoryStorage(): LeaseCacheStorage {
  let current: CachedLeaseRecord | null = null;
  return {
    get: () => current,
    set: (record) => {
      current = record;
    },
    remove: () => {
      current = null;
    },
  };
}

/**
 * Caches a signed ES256 lease and verifies it offline until `graceUntil` expires
 * (or `forceRefresh: true` is passed), minimizing server round-trips.
 */
export function createCachedLeaseVerifier(options: CachedLeaseVerifierOptions): CachedLeaseVerifier {
  const storage = options.storage ?? createMemoryStorage();
  const pinnedJwk = options.pinnedPublicKeyJwk
    ? sanitizePublicJwk(options.pinnedPublicKeyJwk)
    : null;
  const now = options.now ?? (() => Date.now());

  return {
    async check({ licenseKey, instanceId, forceRefresh = false }): Promise<CachedLeaseCheckResult> {
      const nowMs = now();

      if (!forceRefresh) {
        const cached = await storage.get();
        if (cached && cached.leasePayload.instanceId === instanceId) {
          const jwk = pinnedJwk ?? cached.publicKeyJwk;
          const verified = await verifyOfflineLease(jwk, cached.leasePayload, cached.signature, nowMs);
          if (verified.valid) {
            return {
              valid: true,
              source: 'cache',
              payload: cached.leasePayload,
            };
          }
        }
      }

      const validateRes = await options.client.validate({ licenseKey, instanceId });
      if (!validateRes.ok || !validateRes.data.leasePayload || !validateRes.data.signature) {
        if (validateRes.status === 403) {
          await storage.remove();
        }
        return {
          valid: false,
          source: 'network',
          status: validateRes.status,
          reason: validateRes.data.status ?? validateRes.data.error ?? 'validation_failed',
        };
      }

      let publicKeyJwk = pinnedJwk;
      if (!publicKeyJwk) {
        const pkRes = await options.client.getPublicKey();
        if (pkRes.ok && pkRes.data.publicKeyJwk) {
          publicKeyJwk = sanitizePublicJwk(pkRes.data.publicKeyJwk);
        } else if (validateRes.data.publicKeyJwk) {
          publicKeyJwk = sanitizePublicJwk(validateRes.data.publicKeyJwk);
        }
      }

      if (!publicKeyJwk) {
        return {
          valid: false,
          source: 'none',
          reason: 'missing_public_key',
        };
      }

      const verifyRes = await verifyOfflineLease(
        publicKeyJwk,
        validateRes.data.leasePayload,
        validateRes.data.signature,
        nowMs
      );
      if (!verifyRes.valid) {
        return {
          valid: false,
          source: 'network',
          status: validateRes.status,
          reason: verifyRes.reason,
        };
      }

      await storage.set({
        leasePayload: validateRes.data.leasePayload,
        signature: validateRes.data.signature,
        publicKeyJwk,
      });

      return {
        valid: true,
        source: 'network',
        status: validateRes.status,
        payload: validateRes.data.leasePayload,
      };
    },

    async clear(): Promise<void> {
      await storage.remove();
    },
  };
}
