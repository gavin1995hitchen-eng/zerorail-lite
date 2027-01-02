# Quickstart for Beginners — ZeroRail Edge (10-Minute Setup)

> **Scope note (`zerorail-lite` readers):** This guide documents deploying the **complete commercial ZeroRail Edge starter kit** (`worker/index.ts`, Gumroad/Polar webhooks, `/api/license/*`, `/api/ops/summary`, `npm test`, and `npm run deploy`). **MIT `zerorail-lite` does NOT include that deployable Worker** — it provides the standalone `crypto.ts` helpers, `migrations/0001_init.sql`, `scripts/import_lemonsqueezy.py`, `scripts/generate_es256_keypair.mjs`, and `examples/` client verifiers. Steps 1, 4, and 5 require either your own custom Worker or the paid [ZeroRail Edge kit](https://zerorail-demo.cojenapps.workers.dev).

This plain-English guide walks you through deploying **ZeroRail Edge** on Cloudflare's free tier, wiring up **Gumroad** (no Stripe needed) or **Polar.sh**, migrating an existing **Lemon Squeezy** license CSV, and testing offline license verification — even if this is your first Cloudflare Worker project.

> **Important honest note:** Automated tests confirm the covered flows work, not that a deployment is invulnerable. Before taking live payments, double-check your own secrets, webhook URLs, tax/refund settings, and formal compliance obligations (for example, ZeroRail Edge is not a SOC 2 or ISO 27001 certification).

---

## What you need before starting

1. A free **Cloudflare** account (Workers Free + D1 Free require no monthly fee).
2. **Node.js 20 or newer** (`node -v`).
3. **Python 3.10 or newer** (only needed if migrating a Lemon Squeezy CSV with `scripts/import_lemonsqueezy.py` — or use the free zero-upload browser wizard at `/tools/lemonsqueezy-to-d1.html`).
4. Either a **Gumroad** account (zero Stripe required) or a **Polar.sh** account.

---

## Step 1: Install & verify locally (~2 minutes)

Open a terminal inside the `track-b-zerorail` folder:

```bash
npm install
npm test
npm run build
```

Everything should pass locally before you touch Cloudflare.

---

## Step 2: Create your free Cloudflare D1 database (~2 minutes)

1. Log in to Cloudflare from your terminal:
   ```bash
   npx wrangler login
   ```
2. Create the database:
   ```bash
   npx wrangler d1 create zerorail-db
   ```
3. Copy the `database_id` printed in the terminal and paste it into `wrangler.jsonc` under `d1_databases[0].database_id` (replacing `REPLACE_WITH_YOUR_D1_DATABASE_ID`).
4. Apply the schema to your remote database:
   ```bash
   npx wrangler d1 migrations apply zerorail-db --remote
   ```

---

## Step 3: Generate & upload your secrets (~2 minutes)

Never paste secret keys into `wrangler.jsonc`, your client app, or git commits. Always store them with `wrangler secret put`.

### 3A. Generate your ES256 offline-lease keypair

ZeroRail Edge signs 72-hour offline leases with **ES256 (ECDSA P-256)** on the server. Clients only need the **public key** (`GET /api/license/public-key`).

Run the zero-dependency generator script (it never writes private keys to disk):

```bash
node scripts/generate_es256_keypair.mjs --dry-check
```

Then pipe **only** the private JWK directly into Cloudflare Secrets:

- **macOS / Linux / Git Bash:**
  ```bash
  node scripts/generate_es256_keypair.mjs --private-only | npx wrangler secret put LEASE_SIGNING_PRIVATE_JWK
  ```
- **Windows PowerShell 5.1:**
  ```powershell
  node scripts/generate_es256_keypair.mjs --private-only | npx wrangler secret put LEASE_SIGNING_PRIVATE_JWK
  ```

> Tip: If you want to pin the matching public key inside your desktop/CLI app at build time, run `node scripts/generate_es256_keypair.mjs` once into a secure password manager (NOT inside your git repo), upload **only** `privateJwk` via `wrangler secret put LEASE_SIGNING_PRIVATE_JWK`, and copy **only** `publicKeyJwk` into your client app. Or simply fetch `publicKeyJwk` from `GET /api/license/public-key` after deploying.

### 3B. Upload your pepper & admin token

Generate two separate long random strings (at least 32 characters / 32 random bytes):

```bash
# Generate random hex values locally with Node:
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Upload each as a Cloudflare secret:

```bash
npx wrangler secret put LICENSE_HASH_PEPPER
npx wrangler secret put OPS_ADMIN_TOKEN
```

> **Save a backup of `LICENSE_HASH_PEPPER` in your password manager.** It is used to hash every license key in D1. If you change it later, previously hashed keys will stop matching until re-imported.

---

## Step 4: Connect Gumroad OR Polar.sh (~2 minutes)

Pick **one** provider in `wrangler.jsonc` (`vars.PAYMENT_PROVIDER`).

### Option A: Gumroad (zero Stripe account needed)

1. In `wrangler.jsonc`, set:
   - `"PAYMENT_PROVIDER": "gumroad"`
   - `"GUMROAD_PRO_PRODUCT_ID": "<your pro product id>"`
   - `"GUMROAD_TEAM_PRODUCT_ID": "<your team product id>"`
   - `"GUMROAD_SELLER_ID": "<your gumroad seller id>"` (recommended — rejects unexpected sellers)
   - Optional: `"GUMROAD_CHECKOUT_PRO_URL"` and `"GUMROAD_CHECKOUT_TEAM_URL"`
2. Generate another random secret and upload it:
   ```bash
   npx wrangler secret put GUMROAD_PING_SECRET
   ```
3. In your Gumroad product/account **Ping** settings, set the webhook URL to:
   ```text
   https://<your-worker-url>/api/webhooks/gumroad?token=<your-GUMROAD_PING_SECRET>
   ```

### Option B: Polar.sh (Standard Webhooks)

1. In `wrangler.jsonc`, set:
   - `"PAYMENT_PROVIDER": "polar"`
   - `"POLAR_ORG_ID": "<your polar org id>"`
   - `"POLAR_PRO_PRODUCT_ID"` and `"POLAR_TEAM_PRODUCT_ID"`
   - `"POLAR_PRO_BENEFIT_ID"` and `"POLAR_TEAM_BENEFIT_ID"`
   - Optional: `"POLAR_CHECKOUT_PRO_URL"` and `"POLAR_CHECKOUT_TEAM_URL"`
2. In Polar.sh, create a webhook endpoint pointing to:
   ```text
   https://<your-worker-url>/api/webhooks/polar
   ```
   Subscribe to `order.paid`, `order.refunded`, `refund.updated`, `subscription.revoked`, and `dispute.created`.
3. Upload Polar's `whsec_...` signing secret:
   ```bash
   npx wrangler secret put POLAR_WEBHOOK_SECRET
   ```

---

## Step 5: Switch to `live` mode & deploy (~1 minute)

In `wrangler.jsonc`:

1. Set `"PAYMENT_MODE": "live"`.
2. Set `"DEMO_RESET_SAFE": "false"`.
3. Deploy:
   ```bash
   npm run deploy
   ```

### Quick 4-URL smoke check

Replace `<your-worker-url>` with your deployed `workers.dev` or custom domain:

1. `GET https://<your-worker-url>/api/health` -> expect `200` with `"mode": "live"`.
2. `GET https://<your-worker-url>/api/license/public-key` -> expect `200` with `alg: "ES256"`, `kid`, and `publicKeyJwk` (confirm there is **no** `"d"`, `"key_ops"`, or `"ext"` field).
3. `POST https://<your-worker-url>/api/test-checkout/simulate` -> expect **`404`** (sandbox simulator is automatically disabled outside `mock_local`).
4. `GET https://<your-worker-url>/api/ops/summary` -> expect **`401`** without a header, and **`200`** with `Authorization: Bearer <your-OPS_ADMIN_TOKEN>`.

---

## Step 6: Migrate an existing Lemon Squeezy CSV (before March 31, 2027)

If you have existing Lemon Squeezy license keys, convert them locally on your machine. **Raw license keys are never written to the SQL output or JSON report** — only `HMAC-SHA256(LICENSE_HASH_PEPPER, UPPER(key))`.

1. **Test on bundled synthetic data first:**
   ```bash
   python3 scripts/import_lemonsqueezy.py \
     --dry-run \
     --out ./demo-migration.sql \
     --report ./demo-report.json
   ```
2. **Convert your real CSV export** using the exact same `LICENSE_HASH_PEPPER` stored in Cloudflare Secrets:
   - **macOS / Linux:**
     ```bash
     LICENSE_HASH_PEPPER="<your-prod-pepper>" \
       python3 scripts/import_lemonsqueezy.py \
       --input ./lemonsqueezy-licenses.csv \
       --env live \
       --out ./migration.sql \
       --report ./migration-report.json
     ```
   - **Windows PowerShell 5.1:**
     ```powershell
     $env:LICENSE_HASH_PEPPER = "<your-prod-pepper>"
     python3 scripts/import_lemonsqueezy.py --input .\lemonsqueezy-licenses.csv --env live --out .\migration.sql --report .\migration-report.json
     ```
3. Open `migration-report.json` and review skipped rows, duplicates, and status conflicts.
4. Apply the SQL to remote D1 (**do NOT pass `--sqlite-tx`** for remote D1 — Cloudflare D1 rejects explicit `BEGIN TRANSACTION` / `COMMIT` statements):
   ```bash
   npx wrangler d1 execute zerorail-db --remote --file=./migration.sql
   ```
5. It is safe to re-run the import with a newer CSV later: generated `ON CONFLICT` upserts keep existing `activation_count` and never turn a `revoked` key back to `active`.
6. Run a quick read-only check:
   ```bash
   npx wrangler d1 execute zerorail-db --remote --command "SELECT provider, env, status, COUNT(*) AS cnt FROM licenses GROUP BY provider, env, status;"
   ```

Prefer zero command-line tools? Use the free browser-only wizard at `/tools/lemonsqueezy-to-d1.html` (0 bytes uploaded).

---

## Step 7: Test offline ES256 verification

Run the included runnable self-tests right now — zero server required:

```bash
# JavaScript (Node 20+ pure Web Crypto, zero dependencies)
node examples/javascript/verify_license.mjs --self-test

# TypeScript strict check
npx tsc --strict --noEmit --target ES2022 --module ESNext --moduleResolution bundler examples/typescript/zerorail-client.ts

# Python 3.12+ (automatically fetches cryptography via uv)
uv run --with cryptography python examples/python/verify_license.py --self-test
```

All three examples verify the exact canonical `v: 2` JSON message signed by `worker/crypto.ts`.

---

## Troubleshooting common errors

| HTTP / Symptom | Likely Cause | How to Fix |
|---|---|---|
| **`503` — `Lease signing key not configured`** | `LEASE_SIGNING_PRIVATE_JWK` is missing or malformed JSON in `sandbox`/`live` mode. | Run `node scripts/generate_es256_keypair.mjs --private-only \| npx wrangler secret put LEASE_SIGNING_PRIVATE_JWK` and ensure the full JSON object (`kty`, `crv`, `x`, `y`, `d`) was saved. |
| **`503` — `License verifier not configured`** or **`Webhook secrets not configured`** | `LICENSE_HASH_PEPPER` or `POLAR_WEBHOOK_SECRET` is not set. | ZeroRail intentionally fails closed in `sandbox`/`live` mode. Set both via `npx wrangler secret put`. |
| **`503` — `GUMROAD_PING_SECRET must be set in live mode`** | Running `PAYMENT_MODE="live"` with Gumroad without a Ping secret. | Run `npx wrangler secret put GUMROAD_PING_SECRET` and append `?token=<secret>` to your Gumroad Ping URL. |
| **`503` — `GUMROAD_PRO_PRODUCT_ID and GUMROAD_TEAM_PRODUCT_ID not configured`** | Product IDs missing from `wrangler.jsonc`. | Add both Gumroad product IDs and redeploy. |
| **`503` — `POLAR_ORG_ID not configured`** or **`POLAR_PRO_BENEFIT_ID ...`** | Missing Polar IDs in `wrangler.jsonc`. | Set `POLAR_ORG_ID`, `POLAR_PRO_BENEFIT_ID`, and `POLAR_TEAM_BENEFIT_ID`, then redeploy. |
| **`503` — `OPS_ADMIN_TOKEN not configured`** | Calling `/api/ops/summary` before setting the token. | Run `npx wrangler secret put OPS_ADMIN_TOKEN`. |
| **`403` — `Maximum activations reached`** | Device seat cap hit (default: 3 seats Pro, 10 seats Team). | Release an unused device with `POST /api/license/deactivate` (passing `licenseKey` and `instanceId`). |
| **`403` — `License environment mismatch`** | A `test` key (for example `ZRTEST-...` or a dry-run CSV import) was sent to a `live` Worker, or vice versa. | Use `--env live` when importing real keys, and confirm `PAYMENT_MODE` matches the key's environment. |
| **`403` — `License is revoked` / `License is expired`** | Refund/dispute webhook revoked the key, or the key is marked `expired`. | Expected behavior. Check `orders` and `licenses` in D1 to inspect the order status. |
| **`403` — `Invalid webhook signature` / `Invalid Gumroad ping token`** | Mismatched secret, wrong `?token=` query param, or clock drift > 5 minutes. | Confirm `POLAR_WEBHOOK_SECRET` or `GUMROAD_PING_SECRET` matches the MoR dashboard exactly. |
| **`404` on `/api/test-checkout/simulate`** | Expected outside `mock_local`. | Only use the simulator in local/demo mode (`PAYMENT_MODE="mock_local"`). |
| **`429` — `Rate limit exceeded`** | Too many requests from one IP within 60 seconds (60/min on `/api/license/*`, 30/min on `/api/test-checkout/*`). | Wait the seconds returned in the `Retry-After` header and cache valid ES256 leases locally instead of validating on every launch. |
| **Remote D1 rejects `BEGIN TRANSACTION`** | SQL was generated with `--sqlite-tx`. | Re-generate SQL **without** `--sqlite-tx` (remote D1-safe mode is the default). |

---

## Where to go next

- Live SDK integration reference: `/docs/sdk-integration.html`
- Lemon Squeezy shutdown landing page: `/solutions/lemon-squeezy-migration.html`
- Free browser CSV → D1 wizard: `/tools/lemonsqueezy-to-d1.html`
- Detailed cutover checklist: [`../MIGRATING_FROM_LEMON_SQUEEZY.md`](../MIGRATING_FROM_LEMON_SQUEEZY.md)
