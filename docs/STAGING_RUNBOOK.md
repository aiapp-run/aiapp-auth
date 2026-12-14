# Staging Runbook (`aiapp-auth`)

Deployment and rollback runbook for `aiapp-auth-staging` (`https://staging-auth.aiapp.run`), aligned with `aiapp-core/docs/STAGING_TOPOLOGY.md`.

## Worker & Bindings
- Config: `packages/auth-worker/wrangler.jsonc` (`--env staging`)
- Worker name: `aiapp-auth-staging`
- D1 (`DATABASE`): `aiapp-auth-db-staging` (migrations under `drizzle`)
- KV (`KV`): `aiapp-auth-kv-staging`
- Assets (`ASSETS`): `../auth-ui/dist`
- Required Secret: `BETTER_AUTH_SECRET` (minimum 32 characters; forbidden in plaintext `vars`)
- White-label Brand Vars: `AUTH_BRAND_NAME`, `AUTH_BRAND_SUBTITLE`, `AUTH_BRAND_ACCENT`

## Staging Deployment Steps
1. Provision D1 `aiapp-auth-db-staging` and KV `aiapp-auth-kv-staging` and record their IDs in `packages/auth-worker/wrangler.jsonc` (`env.staging`).
2. Apply migrations: `wrangler d1 migrations apply aiapp-auth-db-staging --env staging --remote`.
3. Provision secret: `wrangler secret put BETTER_AUTH_SECRET --env staging`.
4. Build and deploy: `pnpm run build && wrangler deploy --config packages/auth-worker/wrangler.jsonc --env staging`.
5. Verify `/health` (`200`), `/.well-known/oauth-authorization-server/api/auth`, and `/api/auth/brand`.

## Rollback
1. Run `wrangler rollback --config packages/auth-worker/wrangler.jsonc --env staging`.
2. Re-verify `/health` and OAuth discovery before unblocking downstream workers.
