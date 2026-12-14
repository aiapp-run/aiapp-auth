# aiapp-auth

Brand-neutral open identity & OAuth2/PKCE SSO issuer for the AI App ecosystem (`aiapp-run`).

## Packages

- `@aiapp-run/auth-worker`: Cloudflare Worker (Hono + Drizzle + Better Auth + OAuth2 Provider + D1/KV) with white-label `GET /api/auth/brand`.
- `@aiapp-run/auth-ui`: White-label Vue 3 authentication, registration, and OAuth2/PKCE consent SPA.
- `@aiapp-run/auth-verify`: Pure session verification, request guards, and bounded JSON helpers (`createAiappSessionVerifier`).
- `@aiapp-run/dsh-auth`: Standard `#dsh` plugin providing the brand-neutral `aiappAuth` service (`SSO` / `OAuth2 PKCE S256`).

## White-Label Configuration

Configure `AUTH_BRAND_NAME`, `AUTH_BRAND_SUBTITLE`, `AUTH_BRAND_ACCENT` (`#RRGGBB`), and `AUTH_COOKIE_DOMAIN` in `packages/auth-worker/wrangler.jsonc` (copy from `packages/auth-worker/wrangler.jsonc.example` for self-hosting).
