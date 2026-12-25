# myplan-mcp-server

Standalone remote **Model Context Protocol (MCP)** server that connects ChatGPT securely to the existing **MyPlan** Android application's Firebase/Firestore backend over HTTPS using stateless Streamable HTTP transport and OAuth 2.1 with PKCE (`S256`).

## Key Architecture & Safeguards

- **12 standardized MCP tools** registered via `server.registerTool()` with strict Zod input schemas, Zod output schemas, accurate annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`), and validated `structuredContent`.
- **OAuth 2.1 + PKCE (`S256`) + RFC 8707 resource binding:** All authorization codes, access tokens, and refresh tokens are strictly bound to `${PUBLIC_BASE_URL}/mcp`.
- **Google Sign-In only verification:** Verifies Google ID tokens locally using RS256 cryptography against Google's official JWKS (`https://www.googleapis.com/oauth2/v3/certs`), requires `email_verified === true`, and resolves existing users via Firebase Admin `getUserByEmail()`. Never auto-creates Firebase users.
- **Persistent account linking:** One-time link bound server-side to the verified Firebase UID. Caller-supplied `userId` / `uid` / `email` fields are rejected by strict schemas.
- **Named Firestore database only:** Connects strictly to project `gen-lang-client-0244131360` and named database `ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307` (never `(default)`).
- **Authoritative runtime schema gate:** `MYPLAN_SCHEMA_VERIFIED` defaults to `false`. While `false`, all `FirestoreMyPlanRepository` operations fail closed with `SCHEMA_NOT_CONFIGURED` and `GET /ready` returns `503`.
- **Durable server-only state:** OAuth tokens/links, high-impact confirmations, rate limits, user IANA timezone preferences, and idempotency leases are stored in isolated top-level Firestore collections inside the same named database (never modifying Android `users/{uid}` documents).

## Project Structure

```text
myplan-mcp-server/
├── src/
│   ├── config/env.ts                        # Zod + strict production env validation
│   ├── firebase/
│   │   ├── admin.ts                         # Named-database Firebase Admin initializer
│   │   ├── schema.mapping.ts                # Static Android schema contract & runtime gate helpers
│   │   ├── myplanCodec.ts                   # Android Firestore payload codec & noon splitting
│   │   ├── repository.ts                    # UID-scoped MyPlanRepository interface
│   │   └── firestoreRepository.ts           # Fail-closed production Firestore adapter
│   ├── auth/
│   │   ├── types.ts                         # OAuth 2.1 & AuthenticatedUser types
│   │   ├── tokenStore.ts                    # SHA-256 token/code helpers & in-memory dev store
│   │   ├── firestoreTokenStore.ts           # Durable Firestore OAuth store (mcp_oauth_*)
│   │   ├── googleVerifier.ts                # RS256 JWKS verifier + Firebase Auth user lookup
│   │   ├── oauthService.ts                  # PKCE S256, redirect & RFC 8707 checks, DCR cap
│   │   ├── oauthRoutes.ts                   # Discovery metadata, DCR, authorize, callback, token, revoke
│   │   ├── rateLimiter.ts                   # Multi-instance Firestore fixed-window rate limiter
│   │   ├── signInPage.ts                    # Dedicated escaped Google Sign-In page + CSP
│   │   └── middleware.ts                    # Bearer auth + resource-binding enforcement
│   ├── permissions/
│   │   ├── policy.ts                        # 3-tier server-enforced policy
│   │   ├── confirmationStore.ts             # Confirmation interfaces & in-memory dev store
│   │   ├── firestoreConfirmationStore.ts    # Durable transactional confirmation store
│   │   └── confirmationPage.ts              # Google-verified confirmation review/decision pages
│   ├── preferences/
│   │   ├── timezoneStore.ts                 # Async IANA timezone interface & in-memory dev store
│   │   └── firestoreTimezoneStore.ts        # Durable mcp_user_preferences store (default: Asia/Tehran)
│   ├── validation/
│   │   ├── schemas.ts                       # Strict Zod schemas rejecting unknown fields
│   │   ├── idempotency.ts                   # Idempotency interfaces & in-memory dev store
│   │   └── firestoreIdempotencyStore.ts     # Durable transactional lease-based idempotency store
│   ├── tools/
│   │   ├── outputSchemas.ts                 # Zod output schemas for all 12 tools
│   │   ├── readTools.ts                     # 7 read-only tools
│   │   ├── writeTools.ts                    # 5 mutating tools (timezone, create/update/plan/delete)
│   │   └── registerTools.ts                 # McpServer.registerTool() registration & error mapping
│   ├── server/
│   │   ├── mcpFactory.ts                    # Per-request UID-bound McpServer factory
│   │   └── createApp.ts                     # Express app, /health, /ready, confirmations, /mcp
│   └── index.ts                             # Server bootstrap & periodic cleanup timer
├── tests/                                   # Automated Node test suite (no production Firebase access)
├── assets/                                    # 4 distinct transparent RGBA icons (logos 500x500, composer 256x256)
├── public/                                    # Standalone CSP-safe Privacy Policy, Terms draft, and Support HTML
├── scripts/generate-icons.mjs                 # Deterministic generator for 4 transparent light/dark PNG icons
├── scripts/package-submission.mjs             # Allowlist-only ZIP packager with manifest/icon/secret checks
├── mcp.json                                   # Agent Plugins 1.0 streamable-http + OAuth DCR declaration
├── plugin.json                                # Agent Plugins 1.0 manifest with interface & 5+3 review cases
├── Dockerfile                               # Multi-stage production container (non-root, port 8080)
├── .dockerignore                            # Excludes secrets, .env, tests, and local dev artifacts
├── SCHEMA_AUDIT.md                          # Android schema & server-only collection reference
└── .env.example                             # Documented environment variables
```

## 1. All 12 MCP Tools

| Tool | Scope | Category | Destructive Hint | Notes |
|---|---|---|---|---|
| `get_user_profile` | `myplan:read` | `READ_ONLY` | `false` | Returns profile, OAuth-verified email, and explicit IANA timezone (default `Asia/Tehran`). |
| `get_goals` | `myplan:read` | `READ_ONLY` | `false` | Lists goals owned by the authenticated Firebase UID. |
| `get_activities` | `myplan:read` | `READ_ONLY` | `false` | Queries `scheduleBlocks` scoped strictly to the authenticated UID. |
| `get_daily_schedule` | `myplan:read` | `READ_ONLY` | `false` | Returns ordered activities and synthesized daily plan for a `YYYY-MM-DD` date. |
| `get_weekly_schedule` | `myplan:read` | `READ_ONLY` | `false` | Returns a 7-day schedule starting at `weekStartDate`. |
| `get_statistics` | `myplan:read` | `READ_ONLY` | `false` | Computes completion counts, minutes, and completion rate across a date range. |
| `find_free_time` | `myplan:read` | `READ_ONLY` | `false` | Finds available windows between busy schedule blocks. |
| `set_user_timezone` | `myplan:write` | `SCHEDULING_WRITE` | `false` | Persists explicit IANA timezone in `mcp_user_preferences` (idempotent). |
| `create_activity` | `myplan:write` | `SCHEDULING_WRITE` | `false` | Creates a `scheduleBlock` (splitting across `12:00` if needed; idempotent). |
| `update_activity` | `myplan:write` | `SCHEDULING_WRITE` | `false` | Updates an existing block using Android-verified statuses (`planned`, `in_progress`, `completed`, `skipped`). Does **not** accept `cancelled` or `confirmationId`. |
| `create_daily_plan` | `myplan:write` | `SCHEDULING_WRITE` / `HIGH_IMPACT` | `true` | Non-destructive when `replaceExisting: false`. When `replaceExisting: true`, requires single-use Google-verified confirmation and cleans up orphaned linked records without touching other dates or goal templates. |
| `delete_activity` | `myplan:write` | `HIGH_IMPACT` | `true` | Always requires explicit single-use Google-verified confirmation. Cascades hard deletes across split `-am`/`-pm` blocks, linked `upcomingActivities`, and linked `scheduledActivities` (preserves `goalActivities`). |

## 2. Confirmation Approval Workflow

High-impact actions (`delete_activity` and `create_daily_plan` with `replaceExisting: true`) enforce a durable, server-side confirmation flow:

1. Calling the tool without an approved token stores a SHA-256-hashed, single-use pending record in `mcp_confirmations` (default TTL: `300s`) and returns `CONFIRMATION_REQUIRED` with a `confirmationId` and `confirmationUrl` (`/confirmations/review?token=...`).
2. `GET /confirmations/review?token=...` never mutates state and never discloses private activity details before identity verification.
3. The user clicks through `POST /confirmations/auth/start` to complete Google Sign-In via `/oauth/google/callback`.
4. Only after verifying the Google identity matches the owning Firebase UID does the server issue a short-lived `HttpOnly` review session cookie (`mcp_confirmation_auth_sessions`) and render the details + CSRF-protected approve/reject form (`POST /confirmations/decision`).
5. Retrying the exact tool call with the approved `confirmationId` atomically consumes the confirmation inside a Firestore transaction (verifying UID, tool name, payload hash, and expiration).
6. Bearer-authenticated endpoints (`GET /confirmations/pending`, `POST /confirmations/approve`, `POST /confirmations/reject`) remain supported for Android/API clients.

## 3. Run Locally, Lint, Build, and Test

```bash
cd myplan-mcp-server
npm ci
cp .env.example .env
# Edit .env for local development (set NODE_ENV=development for volatile in-memory mode).
npm run lint
npm run build
npm test
npm run dev
```

All automated tests use isolated in-memory doubles (and ephemeral RSA-2048 keys for Google JWKS verification) and never touch production Firebase or deploy anything.

## 4. Environment Variable Inventory

| Variable | Classification | Production Default / Rule | Notes |
|---|---|---|---|
| `PUBLIC_BASE_URL` | **Required in prod** | Must be explicit `https://` URL | No trailing slash, credentials, query, fragment, or localhost/loopback host. |
| `FIREBASE_PROJECT_ID` | **Required in prod** | Must equal `gen-lang-client-0244131360` | Startup fails if omitted or mismatched in production. |
| `FIRESTORE_DATABASE_ID` | **Required in prod** | Must equal `ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307` | Must be explicitly set in production; `(default)` is rejected. |
| `GOOGLE_OAUTH_CLIENT_ID` | **Required in prod** | Explicit non-empty string | Web OAuth 2.0 client ID in the same GCP/Firebase project. |
| `GOOGLE_OAUTH_CLIENT_SECRET` | **Required in prod / Sensitive** | Explicit secret | Inject via Secret Manager; never commit or log. |
| `TOKEN_SIGNING_SECRET` | **Required in prod / Sensitive** | Explicit string, min 32 chars | Inject via Secret Manager; ephemeral fallback disabled in production. |
| `MYPLAN_SCHEMA_VERIFIED` | **Explicit runtime gate** | Defaults to `false` | While `false`, Firestore repository calls throw `SCHEMA_NOT_CONFIGURED` and `/ready` returns `503`. Set `true` only after verifying target project/database mapping. |
| `OAUTH_ENABLE_DEV_CALLBACKS` | **Dev/Test only** | Must be `false` in production | Startup fails if `true` when `NODE_ENV=production`. |
| `OAUTH_DEV_REDIRECT_URIS` | **Dev/Test only** | `http://127.0.0.1:6274/oauth/callback` | Honored only when `OAUTH_ENABLE_DEV_CALLBACKS=true` outside production. |
| `OAUTH_ALLOWED_REDIRECT_URIS` | **Preferred explicit config** | `""` (empty until provided) | Exact-match HTTPS allowlist. Populate with verified OpenAI redirect URI(s) once obtained. |
| `OAUTH_ALLOWED_REDIRECT_PREFIXES` | **Transitional legacy** | Existing ChatGPT prefixes | Uses strict parsed origin + path-segment boundary matching. Clear once migrated to exact URIs. |
| `OAUTH_ALLOWED_CLIENT_IDS` | Optional in prod | `""` | Additional pre-registered client IDs. |
| `OAUTH_ENABLE_DCR` | Optional in prod | `true` | Enables `/oauth/register` (RFC 7591). |
| `OAUTH_MAX_CLIENTS` | Optional in prod | `500` (`1..10000`) | Caps dynamically registered OAuth clients (`429` when full). |
| `ACCESS_TOKEN_TTL_SECONDS` | Optional in prod | `900` (`60..3600`) | Bearer access token lifetime. |
| `REFRESH_TOKEN_TTL_SECONDS` | Optional in prod | `2592000` (`3600..7776000`) | Rotating refresh token family lifetime. |
| `AUTH_CODE_TTL_SECONDS` | Optional in prod | `120` (`30..600`) | Single-use authorization code lifetime. |
| `CONFIRMATION_TOKEN_TTL_SECONDS` | Optional in prod | `300` (`60..900`) | Confirmation challenge & review session lifetime. |
| `IDEMPOTENCY_TTL_SECONDS` | Optional in prod | `3600` (`60..86400`) | Completed idempotency record retention. |
| `RATE_LIMIT_REGISTER_PER_HOUR` | Optional in prod | `20` (`1..1000`) | Per-IP limit on `POST /oauth/register`. |
| `RATE_LIMIT_AUTHORIZE_PER_MIN` | Optional in prod | `30` (`1..1000`) | Per-IP limit on `GET /oauth/authorize`. |
| `RATE_LIMIT_TOKEN_PER_MIN` | Optional in prod | `60` (`1..2000`) | Per-IP + hashed `client_id` limit on `POST /oauth/token`. |
| `RATE_LIMIT_GOOGLE_PER_MIN` | Optional in prod | `20` (`1..1000`) | Per-IP limit on `/oauth/google/start` and `/oauth/google/callback`. |
| `ALLOWED_CORS_ORIGINS` | Optional in prod | `https://chatgpt.com,https://chat.openai.com` | HTTPS origins only; wildcard `*` is always rejected. |
| `GOOGLE_APPLICATION_CREDENTIALS` | Optional / Sensitive | `""` | Local key file path only; prefer ADC on Cloud Run. |
| `FIREBASE_SERVICE_ACCOUNT_JSON` | Optional / Sensitive | `""` | Inline JSON credentials (validated structurally without printing contents); prefer ADC on Cloud Run. |
| `PORT` | Optional in prod | `8080` (`1..65535`) | Cloud Run injects `PORT`. |
| `NODE_ENV` | Optional | `development` | Set `production` in deployed environments. |
| `OPENAI_APPS_CHALLENGE_TOKEN` | Optional in prod | `""` (unset until portal provides it) | Single-line printable ASCII token served at `GET /.well-known/openai-apps-challenge` as exact plain text (`404` when unset/invalid). Never log its value. |

## 5. Health, Readiness, and OAuth Endpoints

- **`GET /health` (Liveness):** Always returns `200 OK` while the process is running (`{ status: "ok", service, schemaConfigured, toolCount }`). Exposes no secrets, IDs, or user data.
- **`GET /ready` (Readiness):** Checks configuration validity, `MYPLAN_SCHEMA_VERIFIED`, Firebase Admin initialization, named Firestore database selection, durable store wiring, and a cached lightweight Firestore reachability probe (15s cache, 2s timeout). Returns:
  - `200 OK` with `{ status: "ready", service, checks }` when ready.
  - `503 Service Unavailable` with `{ status: "not_ready", reason, service, checks }` distinguishing `configuration_invalid`, `schema_not_verified`, and `dependency_unavailable`.
- **OAuth discovery & endpoints:**
  - `GET /.well-known/oauth-authorization-server`
  - `GET /.well-known/openid-configuration` (OIDC discovery advertising `openid`, `email`, `userinfo_endpoint`, and opaque pairwise `sub`)
  - `GET /.well-known/oauth-protected-resource`
  - `GET /.well-known/oauth-protected-resource/mcp` (advertised in `WWW-Authenticate` on `401 /mcp`)
  - `POST /oauth/register`
  - `GET /oauth/authorize`
  - `POST /oauth/google/start`
  - `GET /oauth/google/callback`
  - `POST /oauth/token`
  - `GET / POST /oauth/userinfo` (Bearer-protected, requires `openid` scope; returns opaque `sub` plus `email`/`email_verified` only with `email` scope)
  - `POST /oauth/revoke`
  - `POST /oauth/revoke-all` (Bearer-authenticated)
- **MCP endpoint:** `POST /mcp` (stateless Streamable HTTP, `mixed` auth: unauthenticated `initialize` / `notifications/initialized` / `ping` / `tools/list` advertise `_meta.securitySchemes`; protected `tools/call` strictly enforces Bearer auth and returns `_meta["mcp/www_authenticate"]` when missing/invalid/expired/wrong-resource; `GET` returns `405`, `DELETE` returns `200`).
- **Domain verification:** `GET /.well-known/openai-apps-challenge` (public, no auth required, `text/plain; charset=utf-8`, exact token body with no trailing newline, `Cache-Control: no-store`; returns `404` when unset or malformed).
- **Public legal & support pages:** `GET /privacy`, `GET /terms`, `GET /support` (public, strict CSP, zero external scripts/trackers, served from `public/*.html`).

## 6. Server-Only Firestore Collections

All server-only collections live as top-level collections inside the **named** database `ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307` and are periodically cleaned up every 5 minutes:

- OAuth: `mcp_oauth_clients`, `mcp_oauth_pending_logins`, `mcp_oauth_auth_codes`, `mcp_oauth_account_links`, `mcp_oauth_access_tokens`, `mcp_oauth_refresh_tokens`
- Confirmations: `mcp_confirmations`, `mcp_confirmation_auth_sessions`
- Rate limits: `mcp_rate_limits`
- Timezone preferences: `mcp_user_preferences`
- Idempotency: `mcp_idempotency_keys`

> **Verification limitation:** Live deployed Firestore security rules are not stored in this repository and must be verified directly in Firebase Console to confirm client access to these top-level `mcp_*` collections remains denied by default.

## 7. Manual Production Configuration Checklist (Before Deployment)

1. Obtain exact ChatGPT/OpenAI production OAuth redirect URI(s) and set `OAUTH_ALLOWED_REDIRECT_URIS` (then retire `OAUTH_ALLOWED_REDIRECT_PREFIXES`).
2. Configure `https://<YOUR_SERVER_DOMAIN>/oauth/google/callback` as an authorized redirect URI on the Web OAuth 2.0 client in Google Cloud Console.
3. Inject `GOOGLE_OAUTH_CLIENT_SECRET` and `TOKEN_SIGNING_SECRET` (32+ bytes) via Secret Manager.
4. Set explicit runtime vars: `NODE_ENV=production`, `PUBLIC_BASE_URL`, `FIREBASE_PROJECT_ID`, `FIRESTORE_DATABASE_ID`, `GOOGLE_OAUTH_CLIENT_ID`, `OAUTH_ENABLE_DEV_CALLBACKS=false`, and `MYPLAN_SCHEMA_VERIFIED=true` (only after verifying target database and security rules).
5. Verify in Firebase Console that deployed `firestore.rules` enforce default-deny on all top-level `mcp_*` collections while preserving Android `users/{uid}` rules.
6. Attach a minimal IAM service account to Cloud Run (ADC) rather than shipping service-account key files.

## 8. Public Submission Assets & Packaging (Stages 5–7)

This repository includes pre-submission assets aligned with Agent Plugins 1.0 without inventing OpenAI approval, redirect URIs, or legal entity details:

- **`mcp.json`** — Agent Plugins 1.0 MCP declaration using `type: "streamable-http"`, `extensions.com.openai.auth` (`type: "mixed"`, `client.mode: "dcr"`, `baseScopes: ["openid", "email"]`, `defaultScopes: ["myplan:read", "myplan:write"]`, RFC 8707 `resource`), and the RFC 2606 placeholder host `https://myplan-mcp.example.com`.
- **`plugin.json`** — Agent Plugins 1.0 manifest with `author`, nested `extensions.com.openai.interface` (4 distinct light/dark logo & composer icon paths and legal/support URLs), and `extensions.com.openai.review.test_cases` containing **5 `positive`** and **3 `negative`** test cases (all `NOT RUN` until verified on a dedicated test deployment; `demo_recording_url` intentionally omitted until a real URL exists).
- **`assets/logo-{light,dark}.png` & `assets/composer-{light,dark}.png`** — Four independent original transparent RGBA PNG icons generated by `scripts/generate-icons.mjs` (500×500 listing logos and 256×256 higher-weight composer icons using the same MyPlan calendar + check-badge identity; final visual brand approval recommended before submission).
- **`public/privacy.html`, `public/terms.html`, `public/support.html`** — Standalone, CSP-safe static pages also served by Express at `/privacy`, `/terms`, and `/support`. Terms of Service are explicitly marked as a **draft not yet reviewed by a lawyer**.
- **`npm run package:submission`** — Runs `scripts/package-submission.mjs` to create `release/myplan-mcp-submission.zip` using a strict 9-file allowlist (`mcp.json`, `plugin.json`, `assets/logo-light.png`, `assets/logo-dark.png`, `assets/composer-light.png`, `assets/composer-dark.png`, `public/privacy.html`, `public/terms.html`, `public/support.html`). Validates manifest schemas, 4 distinct icon assets (dimensions/transparency/5 MiB limit), official `review.test_cases.positive`/`negative` fields, forbidden filenames, internal project/database IDs, and secret patterns. Server source code, `dist/`, `.env*`, credentials, `tests/`, `README.md`, and `SCHEMA_AUDIT.md` are never packaged.

> **Before submitting to OpenAI:** Replace `https://myplan-mcp.example.com` in `mcp.json`, `plugin.json`, and `public/*.html` with the real production HTTPS domain, fill all bracketed placeholders (`[LEGAL_ENTITY_NAME]`, `[PRIVACY_CONTACT_EMAIL]`, `[SUPPORT_CONTACT_EMAIL]`, `[JURISDICTION]`, `[REGISTERED_ADDRESS]`, `[EFFECTIVE_DATE]`, `[PRODUCTION_BASE_URL]`), obtain legal review of `/terms` and `/privacy`, set `OPENAI_APPS_CHALLENGE_TOKEN` from the developer portal, approve final icon branding, create the dedicated synthetic reviewer Google account, record the demo video walkthrough, and execute all 5 positive + 3 negative review test cases against a dedicated test environment.


