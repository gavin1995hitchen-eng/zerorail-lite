# Migrating from Lemon Squeezy Before March 31, 2027

Lemon Squeezy stopped accepting new sign-ups on **November 16, 2026** and shuts down payment processing and subscription renewals on **March 31, 2027**.

While Lemon Squeezy points sellers to **Stripe Managed Payments (SMP)**, SMP is not a drop-in replacement if you need built-in digital file delivery, native license keys, affiliate tools, or live outside SMP's supported countries.

This checklist walks through moving a one-time license or micro-SaaS tool to **Cloudflare Workers + D1 + Gumroad (or Polar.sh)** with zero downtime.

## 1. Pick your replacement MoR
- **Gumroad (`PAYMENT_PROVIDER="gumroad"`):** Fastest setup if you want **zero Stripe account**, built-in file hosting, and direct bank payouts. Supports license keys + Ping webhooks natively.
- **Polar.sh (`PAYMENT_PROVIDER="polar"`):** Developer-first MoR with lower fees, Standard Webhooks (`whsec_`), and native subscription/benefit APIs.

## 2. Export your Lemon Squeezy license keys
1. Export your active & disabled license keys CSV from Lemon Squeezy.
2. Convert it locally using our zero-dep script — raw license keys are converted into `HMAC-SHA256(LICENSE_HASH_PEPPER, UPPER(key))` hashes so plaintext keys never sit in SQL backups:
   ```bash
   LICENSE_HASH_PEPPER="your-prod-pepper" \
     python3 scripts/import_lemonsqueezy.py --input ./ls_licenses.csv --out ./migration.sql
   ```
3. Inspect `./migration.sql` (confirm zero raw keys appear) and apply to D1:
   ```bash
   npx wrangler d1 execute zerorail-db --remote --file=./migration.sql
   ```

## 3. Dual-verify during the cutover window
- Existing migrated keys live inside your D1 `licenses` table.
- New buyers receive keys from Gumroad or Polar.sh (synced via `/api/webhooks/gumroad` or `/api/webhooks/polar`).
- Point new checkout buttons on your landing page to Gumroad/Polar; leave old Lemon Squeezy keys honored by checking D1 first (or running `PAYMENT_MODE="live"` once all customers are imported).

## 4. Test before cutting DNS
1. Verify `GET /api/health` returns `200` with `mode: "live"` and your chosen `provider`.
2. Verify `POST /api/test-checkout/simulate` returns **`404`**.
3. Verify `GET /api/ops/summary` returns **`401`** without token and **`200`** with `Bearer OPS_ADMIN_TOKEN`.
4. Issue one test refund and confirm `/api/license/validate` immediately returns **`403`**.

*(Note: Routes such as `/api/webhooks/gumroad`, `/api/webhooks/polar`, `/api/test-checkout/simulate`, and `/api/ops/summary` belong to your custom Worker or the paid ZeroRail Edge starter kit — MIT `zerorail-lite` provides the standalone helpers, SQL schema, migrator, and client verifiers only. General technical migration guide, not legal or tax advice.)*
