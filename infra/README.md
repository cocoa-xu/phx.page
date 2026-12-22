# `phx.page` Staging Infrastructure (Cloudflare Workers + R2 + Durable Objects)

Self-contained staging deployment for `phx.page` across four isolated subdomains:

| Subdomain | Worker Name | Directory | Purpose |
| --- | --- | --- | --- |
| `staging.phx.page` | `phx-page-staging` | `infra/site/` (`wrangler.staging.jsonc`) | COOP/COEP isolated Phoenix IDE + unkernel runtime |
| `live-staging.phx.page` | `phx-page-live-staging` | `infra/site/` (`wrangler.live-staging.jsonc`) | Ultra-lightweight cross-origin Live Share viewer (`/s/<roomId>`; prod: `live.phx.page`) |
| `images-staging.phx.page` | `phx-page-images-staging` | `infra/images-worker/` | R2 bucket `phx-page-images` (`staging/` prefix only, Range 206, Wasm/snapshot `Content-Encoding` negotiation) |
| `signal-staging.phx.page` | `phx-page-signal-staging` | `infra/signal-worker/` | SQLite Hibernatable Durable Object (`SignalRoom`) WebRTC signaling + optional Cloudflare Calls TURN |

All staging origins send `X-Robots-Tag: noindex, nofollow` and `robots.txt` (`Disallow: /`).

---

## 1. Create the Dedicated R2 Bucket

```bash
npx wrangler r2 bucket create phx-page-images
```

> `images-worker` enforces `ASSET_PREFIX` (`staging` or `v1`) so staging and production asset prefixes stay isolated inside the R2 bucket.

---

## 2. Upload Staging Images, Wasm Kernels, Snapshots & `staging/manifest.json`

Dry-run first to validate all 16 local artifacts, check byte sizes against `dist/manifest.json`, and preview the generated `staging/manifest.json`:

```bash
./infra/images-worker/upload_staging_r2.sh --dry-run
```

Upload to R2 (`phx-page-images/staging/...`):

```bash
./infra/images-worker/upload_staging_r2.sh
```

> Pass `--skip-erofs` on subsequent snapshot/kernel updates when the 4 `.erofs` disk images have not changed.

---

## 3. Build the Two Staging Static Bundles

```bash
node ./infra/site/build_dist.mjs --env staging
```

This generates two gitignored folders:
- `infra/site/.dist-staging/` (`staging.phx.page` , IDE, `unkernel/dist/*`, COOP/COEP `_headers`, `runtime_config.js`, `robots.txt`)
- `infra/site/.dist-live-staging/` (`live-staging.phx.page` , viewer shell only, ZERO Wasm/IDE assets, `runtime_config.js`, `robots.txt`, `_headers`)

---

## 4. Deploy All 4 Workers

```bash
# 1. R2 Images + Content-Negotiation Worker
npx wrangler deploy --config ./infra/images-worker/wrangler.jsonc

# 2. SQLite Durable Object WebRTC Signaling Worker (Free-plan compatible)
npx wrangler deploy --config ./infra/signal-worker/wrangler.jsonc

# 3. Main IDE Static Site
npx wrangler deploy --config ./infra/site/wrangler.staging.jsonc

# 4. Cross-Origin Live Share Viewer Site + Clean /s/<roomId> Router
npx wrangler deploy --config ./infra/site/wrangler.live-staging.jsonc
```

---

## 5. Attach Custom Domains (Cloudflare Dashboard or `wrangler.jsonc` routes)

In **Cloudflare Dashboard → Workers & Pages → `<worker>` → Settings → Domains & Routes → Add Custom Domain**:

- `phx-page-staging` → `staging.phx.page`
- `phx-page-live-staging` → `live-staging.phx.page` (prod will be `live.phx.page`)
- `phx-page-images-staging` → `images-staging.phx.page`
- `phx-page-signal-staging` → `signal-staging.phx.page`

---

## 6. Optional: Enable Cloudflare Calls TURN Relay

Without secrets, `signal-worker` returns STUN servers (`stun:stun.cloudflare.com:3478`, `stun:stun.l.google.com:19302`) in `room-ready` and `joined`. To distribute short-lived (1h TTL) Cloudflare Calls TURN credentials automatically for strict symmetric-NAT networks:

```bash
npx wrangler secret put TURN_TOKEN_ID --config ./infra/signal-worker/wrangler.jsonc
npx wrangler secret put TURN_API_TOKEN --config ./infra/signal-worker/wrangler.jsonc
```

---

## 7. Local Verification (No Cloudflare Changes)

```bash
# Syntax checks
node --check ./infra/signal-worker/src/index.js
node --check ./infra/signal-worker/src/protocol.js
node --check ./infra/images-worker/src/index.js
node --check ./infra/site/share-worker.js
node --check ./infra/site/build_dist.mjs
node --check ./infra/site/module_graph.mjs

# Unit tests
node --test \
  ./infra/signal-worker/test/signal_worker.test.mjs \
  ./infra/images-worker/test/images_worker.test.mjs \
  ./infra/site/test/share_worker.test.mjs

# Dry-run R2 upload & manifest generation
./infra/images-worker/upload_staging_r2.sh --dry-run

# Build static staging bundles
node ./infra/site/build_dist.mjs --env staging
```
