# zerorail-lite

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-047857.svg)
[![NoLogin Verified](https://nologin.tools/badges/flat.svg)](https://nologin.tools/tool/zerorail-demo-cojenapps-workers-dev "Verified by NoLoginTools.org")

[![Watch 37s ZeroRail Edge Walkthrough](https://zerorail-demo.cojenapps.workers.dev/media/zerorail-poster.png)](https://zerorail-demo.cojenapps.workers.dev/videos.html)

*37s walkthrough, onboarding clip & full 4m25s demo on [YouTube](https://youtu.be/fy87xRcDTU4) ([Lemon Squeezy Short](https://youtube.com/shorts/VbbHuRB0qBM)) and [zerorail-demo.cojenapps.workers.dev/videos.html](https://zerorail-demo.cojenapps.workers.dev/videos.html) — **`100.00/100`** on [Open Project Directory](https://unaveragetech.github.io/open-project-directory/project/zerorail-edge/) and **Catalog Signals: A · 76/100 Security & Sandbox** on [nologin.tools](https://nologin.tools/tool/zerorail-demo-cojenapps-workers-dev).*

Free, zero-dependency MIT building blocks for migrating off **Lemon Squeezy** (shutting down **March 31, 2027**) to **Cloudflare Workers + D1 + Gumroad or Polar.sh** without Stripe.

## What's included (MIT)

- `crypto.ts` — Pure Web Crypto helpers (`verifyStandardWebhook`, `signStandardWebhook`, `hashLicenseKey`, `signGraceLease`, `verifyGraceLease`, `constantTimeEqual`). Works in Cloudflare Workers, Deno, Bun, Node 20+, and browsers.
- `migrations/0001_init.sql` — Cloudflare D1 (SQLite) schema for idempotent webhooks, monotonic order states, pepper-hashed license keys, atomic seat activations, and zero-PII daily visit counts.
- `scripts/import_lemonsqueezy.py` — Zero-dep Python 3.10+ script converting Lemon Squeezy license export CSVs into pepper-hashed D1 SQL (**raw license keys are never written to SQL**).
- `scripts/generate_es256_keypair.mjs` — Web Crypto ES256 (P-256) keypair generator for asymmetric offline lease signing (private key stays strictly on the server; public key ships in clients).
- `examples/` — Standalone offline ES256 license verifier examples for JavaScript (`examples/javascript/verify_license.mjs`), TypeScript (`examples/typescript/zerorail-client.ts`), and Python (`examples/python/verify_license.py`).
- `docs/QUICKSTART_FOR_BEGINNERS.md` — Step-by-step setup guide for first-time Cloudflare Workers + D1 developers.
- `wrangler.jsonc.example` — Template Wrangler configuration with a placeholder D1 binding (`REPLACE_WITH_YOUR_D1_DATABASE_ID`).
- `fixtures/sample_lemonsqueezy_licenses.csv` — Fictional `@example.com` sample export for testing.
- `MIGRATING_FROM_LEMON_SQUEEZY.md` — Practical cutover checklist ahead of March 31, 2027.

## Quick start

```bash
# Test the Lemon Squeezy -> D1 SQL migrator with synthetic fixtures
python3 scripts/import_lemonsqueezy.py --dry-run --out ./demo-migration.sql

# Run with your real export + production pepper
LICENSE_HASH_PEPPER="your-prod-pepper" \
  python3 scripts/import_lemonsqueezy.py --input ./ls_licenses.csv --out ./migration.sql
```

## Full Starter Kit & Live Sandbox

Want the complete plug-and-play Cloudflare Worker API (Gumroad Ping webhook + verify API, Polar.sh Standard Webhooks, atomic seat caps, `/api/license/deactivate`, zero-PII ops admin endpoint, interactive sandbox UI, and Vitest test suite)?

- **Free Zero-Upload Browser Converter (Lemon Squeezy CSV → D1 SQL):** [https://zerorail-demo.cojenapps.workers.dev/tools/lemonsqueezy-to-d1.html](https://zerorail-demo.cojenapps.workers.dev/tools/lemonsqueezy-to-d1.html)
- **Video Walkthrough Hub (37s trailer + full demo + shorts):** [https://zerorail-demo.cojenapps.workers.dev/videos.html](https://zerorail-demo.cojenapps.workers.dev/videos.html) · YouTube: [4:25 Full Walkthrough](https://youtu.be/fy87xRcDTU4) · [Lemon Squeezy Short](https://youtube.com/shorts/VbbHuRB0qBM)
- **SDK & ES256 Offline Verification Docs:** [https://zerorail-demo.cojenapps.workers.dev/docs/sdk-integration.html](https://zerorail-demo.cojenapps.workers.dev/docs/sdk-integration.html)
- **Lemon Squeezy Migration Guide:** [https://zerorail-demo.cojenapps.workers.dev/solutions/lemon-squeezy-migration.html](https://zerorail-demo.cojenapps.workers.dev/solutions/lemon-squeezy-migration.html)
- **Keygen.sh Alternative on Cloudflare D1:** [https://zerorail-demo.cojenapps.workers.dev/guides/keygen-sh-alternative-cloudflare-d1.html](https://zerorail-demo.cojenapps.workers.dev/guides/keygen-sh-alternative-cloudflare-d1.html)
- **Gumroad Ping vs Polar.sh Standard Webhooks on D1:** [https://zerorail-demo.cojenapps.workers.dev/guides/gumroad-ping-vs-polar-webhooks-d1.html](https://zerorail-demo.cojenapps.workers.dev/guides/gumroad-ping-vs-polar-webhooks-d1.html)
- **Live interactive D1 sandbox:** [https://zerorail-demo.cojenapps.workers.dev](https://zerorail-demo.cojenapps.workers.dev)
- **Free `$0+` Migration Pack (Gumroad):** [https://cojen.gumroad.com/l/wantwb](https://cojen.gumroad.com/l/wantwb)
- **ZeroRail Edge Solo (`$29` once · `MIGRATE27` = `$18.85`):** [https://cojen.gumroad.com/l/qiesnh/MIGRATE27](https://cojen.gumroad.com/l/qiesnh/MIGRATE27)
- **ZeroRail Edge Team / Agency (`$49` once · `MIGRATE27` = `$31.85`):** [https://cojen.gumroad.com/l/cqygz/MIGRATE27](https://cojen.gumroad.com/l/cqygz/MIGRATE27)

## License

[MIT](LICENSE) · *Demo video narration uses `DataCraftsmanAustralia/piper-en_AU-librivox-medium` (CC BY 4.0; includes voice data by Jenny (Dioco)).*
