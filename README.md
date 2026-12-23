# cedrikewers.com

Personal site and project showcase, plus central identity services. Monorepo deployed as three independent Cloudflare Workers via Workers Builds (GitHub, push to `main`).

| Path | Worker | URL |
| --- | --- | --- |
| `/` (root) | `cedrikewers-com` | https://www.cedrikewers.com |
| `services/auth` | `cedrikewers-auth` | https://auth.cedrikewers.com |
| `services/mailer` | `cedrikewers-mailer` | workers.dev (private RPC + key-auth HTTP) |
| `services/fileshare` | `cedrikewers-fileshare` | private; API at https://www.cedrikewers.com/fileshare/api/* |

Each service has its own `package.json`, lockfile and `wrangler.jsonc`, and its own Builds connection with path filters — a push only rebuilds what changed. The apex `cedrikewers.com` points at a home server (nginx) and is intentionally not managed here.

## Site

React + TypeScript + Vite, CSS modules.

```sh
npm install
npm run dev      # local dev server
npm run build    # type-check + production build into dist/
```

- Projects: `src/data/projects.ts`
- Profile photo: drop an image into `public/` and set `PROFILE_PHOTO` in `src/pages/Home.tsx`
- Theme colors and fonts: `src/global.css`
- Login/user area: `src/auth.ts` (talks to the auth service)

## Auth service

Central account for all apps (Cloudflare and home server). Passkeys (WebAuthn), email magic links and 6-digit codes — no passwords. D1 database `cedrikewers-auth`.

- Cookies (all `Domain=.cedrikewers.com; Secure; SameSite=Lax`): `cew_token` — HttpOnly Ed25519 JWT, **7 days**, the actual credential; `cew_user` — readable display hint (email), never trusted for authorization; `cew_refresh` — HttpOnly opaque token, **30 days sliding**, stored hashed in D1.
- Apps verify `cew_token` (cookie or Bearer) offline via `https://auth.cedrikewers.com/.well-known/jwks.json` — no DB call per request. Normal page loads make **zero auth requests**; when the JWT expires, one silent `/api/refresh` rotates the refresh token (reuse detection revokes the family).
- Trade-off: stateless JWTs cannot be revoked before expiry — logout/ban clears cookies and blocks renewal, but a copied token verifies until `exp` (≤7 days).
- SSO: the cookies are shared by every subdomain and the apex home apps.
- Opening a magic link signs nobody in. Its page asks: sign in on this device, or show a 6-digit code to type on the sign-in page of another one. Links work once, for 15 minutes; codes once, for 10 minutes, together with the email address, and die after 5 wrong tries.
- Agents (MCP clients) get access to single apps with OAuth 2.1: authorization code + PKCE, metadata at `/.well-known/oauth-authorization-server`, clients by metadata document or `/oauth/register`, `/oauth/authorize` (consent), `/oauth/token`, `/oauth/revoke`. Their tokens are opaque, bound to one resource, and never work as a login. An app checks them with `POST /oauth/introspect` (form fields `token` and `resource`). Connections are listed on `/account`.
- Our own phone apps sign in the same way, as clients entered by a migration with `ours = 1` (`migrations/0003_apps.sql`). Only those may come back through a scheme of their own, like `com.cedrikewers.journey:/signin`.
- To let agents into another app, add a row to `oauth_resources` (address of its MCP endpoint, name, scopes with a description each); see `migrations/0002_codes_and_oauth.sql`.
- Endpoints: `/api/magic`, `/api/magic/use`, `/api/code`, `/api/passkey/*`, `/api/refresh`, `/api/logout`, `/api/me`, `/verify` (nginx `auth_request`), `/authorize` + `/token` (OIDC-lite code flow for apps on other domains), `/account` (hosted management page).
- Secrets (`wrangler secret put` in `services/auth`): `AUTH_SECRET` (HMAC), `AUTH_JWK` (Ed25519 private JWK).
- Schema changes: add a file in `services/auth/migrations/`, then run `npm run migrate` there (CI deploys do not run migrations).

## Mailer service

Sends mail through Proton SMTP submission (`smtp.protonmail.ch:587`, STARTTLS) as `noreply@ewers.dev`.

- Cloudflare apps: service binding `MAILER` → `env.MAILER.send({ to, subject, html, text })` (private RPC, no public exposure).
- Other apps: `POST https://cedrikewers-mailer.cedrik-ewers.workers.dev/send` with `Authorization: Bearer <MAILER_API_KEY>`.
- Secrets (`wrangler secret put` in `services/mailer`): `SMTP_USER`, `SMTP_PASS` (Proton SMTP token), `MAILER_API_KEY`.

## Fileshare service

Free-for-all bucket on R2 (`cedrikewers-fileshare`, WEUR), capped at **2 GB** total, 100 MB per file. Anyone can list/view/download; only signed-in users can upload, and only delete their own files. Original filenames are kept as R2 keys (collisions get ` (n)` before the extension), so the R2 dashboard stays readable.

- UI: site SPA route `/fileshare`; API: same-origin `/fileshare/api/*`, proxied by the site Worker (`worker/index.ts`, `assets.run_worker_first`) to the private fileshare Worker via service binding.
- Auth: verifies the auth service's Ed25519 access JWTs against cached JWKS — no DB per request. Uploader identity stored in R2 custom metadata.
- Downloads are served with `Content-Disposition: attachment` (inline only for images/PDF), `nosniff` and CSP `sandbox` — uploaded files can never execute on the site origin.
- Usage cap is enforced on upload by summing object sizes (soft cap under concurrent uploads).

## Deployment

Pushes to `main` trigger per-service Workers Builds (`npm run build`, then `npx wrangler deploy`). Local deploys/migrations/secrets use `wrangler` with a `CLOUDFLARE_API_TOKEN` (Workers Scripts Write + D1 Write).
