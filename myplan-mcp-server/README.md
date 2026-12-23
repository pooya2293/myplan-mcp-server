# myplan-mcp-server

Standalone remote **Model Context Protocol (MCP)** server that connects ChatGPT securely to the existing **MyPlan** Android application's Firebase/Firestore backend over HTTPS using Streamable HTTP transport and OAuth 2.1 with PKCE (`S256`).

> **Phase 1 Status:** Database collection names, document paths, and field names are intentionally unconfigured (`SCHEMA_CONFIGURED = false`) until the existing MyPlan Android source files and Firebase config are inspected. All Firestore calls fail closed with `SCHEMA_NOT_CONFIGURED` so wrong paths can never be written.

## Project Structure

```text
myplan-mcp-server/
├── src/
│   ├── config/env.ts                # Zod-validated environment configuration
│   ├── firebase/
│   │   ├── admin.ts                 # Firebase Admin SDK initializer
│   │   ├── schema.mapping.ts        # Exact Android Firestore schema slots (pending Phase 1)
│   │   ├── repository.ts            # UID-scoped MyPlanRepository interface
│   │   └── firestoreRepository.ts   # Fail-closed production Firestore adapter
│   ├── auth/
│   │   ├── types.ts                 # OAuth 2.1 & AuthenticatedUser types
│   │   ├── tokenStore.ts            # SHA-256 hashed token/code store + PKCE helpers
│   │   ├── googleVerifier.ts        # Google OAuth -> existing Firebase UID resolver
│   │   ├── oauthService.ts          # Auth Code + PKCE S256, rotating refresh tokens, revocation
│   │   ├── oauthRoutes.ts           # Discovery metadata, DCR, authorize, callback, token, revoke
│   │   └── middleware.ts            # Bearer token guard
│   ├── permissions/
│   │   ├── policy.ts                # 3-tier server-enforced policy + dynamic HIGH_IMPACT escalation
│   │   └── confirmationStore.ts     # Single-use confirmation challenge store
│   ├── validation/
│   │   ├── schemas.ts               # Strict Zod schemas (reject unknown fields like userId)
│   │   └── idempotency.ts           # Per-user duplicate request protection
│   ├── tools/
│   │   ├── readTools.ts             # 7 read-only tools
│   │   ├── writeTools.ts            # 3 write tools with idempotency & confirmation checks
│   │   └── registerTools.ts         # McpServer tool registration
│   ├── server/
│   │   ├── mcpFactory.ts            # Per-request user-scoped McpServer factory
│   │   └── createApp.ts             # Express app + StreamableHTTPServerTransport
│   └── index.ts                     # Server entry point
├── tests/                           # Automated Node test suite
├── Dockerfile                       # Production container for HTTPS hosting
├── SCHEMA_AUDIT.md                  # Required Android files checklist
└── .env.example                     # Environment variable documentation
```

## 1. Run Locally

```bash
cd myplan-mcp-server
npm install
cp .env.example .env
# Fill in your existing FIREBASE_PROJECT_ID and Google OAuth web client vars.
npm run lint
npm run build
npm test
npm run dev
```

## 2. Environment Variables

See `.env.example` for every variable. Key required production variables:

- `PUBLIC_BASE_URL` — Public HTTPS URL where this server is deployed (no trailing slash)
- `FIREBASE_PROJECT_ID` — Same project ID as the existing MyPlan Android app
- `GOOGLE_OAUTH_CLIENT_ID` / `GOOGLE_OAUTH_CLIENT_SECRET` — Web OAuth 2.0 client in the same Firebase/GCP project
- `TOKEN_SIGNING_SECRET` — Random 32+ byte secret injected via your secret manager
- `MYPLAN_SCHEMA_VERIFIED` — Keep `false` until Phase 1 schema mapping is verified

Never commit `.env`, service account JSON keys, or secrets. On Cloud Run, attach a minimal IAM service account and rely on Application Default Credentials instead of key files.

## 3. OAuth 2.1 Configuration (Google Sign-In)

1. Open Google Cloud Console → **APIs & Services** → **Credentials** in the **same project** as MyPlan Firebase.
2. Create an **OAuth 2.0 Client ID** of type **Web application**.
3. Add the exact authorized redirect URI:
   - Production: `https://<YOUR_SERVER_DOMAIN>/oauth/google/callback`
   - Local dev: `http://localhost:8080/oauth/google/callback`
4. Copy the Client ID and Client Secret into your server secret manager as `GOOGLE_OAUTH_CLIENT_ID` and `GOOGLE_OAUTH_CLIENT_SECRET`.
5. Discovery endpoints exposed automatically:
   - `/.well-known/oauth-authorization-server`
   - `/.well-known/oauth-protected-resource`
   - `/oauth/register` (Dynamic Client Registration, enabled when `OAUTH_ENABLE_DCR=true`)
   - `/oauth/authorize`
   - `/oauth/token`
   - `/oauth/revoke`

## 4. Deploy with HTTPS (Google Cloud Run Example)

```bash
gcloud run deploy myplan-mcp-server \
  --source . \
  --region europe-west2 \
  --allow-unauthenticated \
  --set-env-vars "NODE_ENV=production,FIREBASE_PROJECT_ID=YOUR_PROJECT_ID,PUBLIC_BASE_URL=https://YOUR_SERVICE_URL,MYPLAN_SCHEMA_VERIFIED=false" \
  --set-secrets "GOOGLE_OAUTH_CLIENT_ID=...,GOOGLE_OAUTH_CLIENT_SECRET=...,TOKEN_SIGNING_SECRET=..."
```

> Do not deploy or flip `MYPLAN_SCHEMA_VERIFIED=true` until Phase 1 schema inspection is complete and explicitly approved.

## 5. Connect to ChatGPT

1. In ChatGPT settings, open **Connectors / MCP** and choose **Add custom MCP server**.
2. Enter your HTTPS MCP endpoint: `https://<YOUR_SERVER_DOMAIN>/mcp`.
3. Select **OAuth** authentication (ChatGPT discovers endpoints automatically via `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource`).
4. Sign in with the Google account linked to your existing MyPlan Android account.
5. Verify read-only tools (`get_user_profile`, `get_goals`, `get_daily_schedule`) before testing write actions.

## 6. Permission Categories

- **READ_ONLY** (`myplan:read`): `get_user_profile`, `get_goals`, `get_activities`, `get_daily_schedule`, `get_weekly_schedule`, `get_statistics`, `find_free_time`
- **SCHEDULING_WRITE** (`myplan:write`): `create_activity`, `update_activity` (non-cancel), `create_daily_plan` (`replaceExisting: false`)
- **HIGH_IMPACT** (`myplan:write` + explicit user-approved `confirmationId`): `create_daily_plan` with `replaceExisting: true`, `update_activity` with `status: "cancelled"`

## 7. Run Tests

```bash
npm test
```

All tests run against an isolated `FakeMyPlanRepository` test double and never touch production Firebase.
