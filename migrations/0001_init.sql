-- ZeroRail Edge — Cloudflare D1 Schema (SQLite)
-- Migration: 0001_init.sql
-- Zero-dependency idempotent webhooks, monotonic order states,
-- pepper-hashed license keys, atomic seat tracking, and zero-PII analytics.

CREATE TABLE IF NOT EXISTS webhook_events (
  provider       TEXT NOT NULL,
  event_id       TEXT NOT NULL,
  env            TEXT NOT NULL CHECK (env IN ('test', 'live')),
  event_type     TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  status         TEXT NOT NULL CHECK (status IN ('received', 'processed', 'ignored', 'failed')),
  attempts       INTEGER NOT NULL DEFAULT 1,
  last_error     TEXT,
  received_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  processed_at   TEXT,
  PRIMARY KEY (provider, event_id)
);

CREATE TABLE IF NOT EXISTS orders (
  provider          TEXT NOT NULL,
  order_id          TEXT NOT NULL,
  env               TEXT NOT NULL CHECK (env IN ('test', 'live')),
  product_tier      TEXT NOT NULL CHECK (product_tier IN ('pro', 'team')),
  product_id        TEXT NOT NULL,
  customer_email    TEXT NOT NULL,
  amount_cents      INTEGER NOT NULL CHECK (amount_cents >= 0),
  currency          TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('pending', 'paid', 'refunded', 'disputed')),
  fulfilment_state  TEXT NOT NULL CHECK (fulfilment_state IN ('none', 'queued', 'fulfilled', 'revoked')),
  provider_event_ts INTEGER NOT NULL,
  created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (provider, order_id)
);

CREATE TABLE IF NOT EXISTS licenses (
  license_key_hash  TEXT PRIMARY KEY,
  key_hint          TEXT NOT NULL,
  provider          TEXT NOT NULL,
  order_id          TEXT NOT NULL,
  env               TEXT NOT NULL CHECK (env IN ('test', 'live')),
  tier              TEXT NOT NULL CHECK (tier IN ('pro', 'team')),
  product_id        TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
  max_activations   INTEGER NOT NULL DEFAULT 3,
  activation_count  INTEGER NOT NULL DEFAULT 0,
  created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  revoked_at        TEXT,
  revocation_reason TEXT,
  FOREIGN KEY (provider, order_id) REFERENCES orders(provider, order_id)
);

CREATE TABLE IF NOT EXISTS license_activations (
  license_key_hash TEXT NOT NULL,
  instance_id      TEXT NOT NULL,
  instance_name    TEXT NOT NULL,
  activated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_seen_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (license_key_hash, instance_id),
  FOREIGN KEY (license_key_hash) REFERENCES licenses(license_key_hash)
);

CREATE TABLE IF NOT EXISTS daily_visits (
  day  TEXT PRIMARY KEY,
  hits INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_orders_env_status ON orders(env, status);
CREATE INDEX IF NOT EXISTS idx_licenses_order ON licenses(provider, order_id);
