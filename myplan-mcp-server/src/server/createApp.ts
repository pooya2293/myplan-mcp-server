import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import cookieParser from 'cookie-parser';
import express, { type Express, type Request, type Response } from 'express';
import { z } from 'zod';
import {
  MISSING_TOKEN_FAILURE,
  getResourceMetadataUrl,
  optionalBearerAuth,
  requireBearerAuth,
} from '../auth/middleware.js';
import {
  CONFIRMATION_SESSION_COOKIE,
  OAUTH_STATE_COOKIE,
  createOAuthRouter,
} from '../auth/oauthRoutes.js';
import { OAuthError, type OAuthService } from '../auth/oauthService.js';
import type { RateLimitStoreLike } from '../auth/rateLimiter.js';
import { SIGN_IN_CSP_HEADER } from '../auth/signInPage.js';
import { isValidOpenAiChallengeToken, type ServerConfig } from '../config/env.js';
import {
  MYPLAN_SCHEMA_MAPPING,
  isSchemaVerificationActive,
} from '../firebase/schema.mapping.js';
import {
  renderConfirmationReviewPage,
  renderConfirmationStatusPage,
  renderConfirmationVerifyPage,
} from '../permissions/confirmationPage.js';
import {
  ConfirmationOwnershipError,
  ConfirmationStateError,
  isValidConfirmationTokenFormat,
  isValidConfirmationTokenHash,
} from '../permissions/confirmationStore.js';
import { TOOL_PERMISSION_RULES } from '../permissions/policy.js';
import { buildMcpAuthChallengeResult } from '../tools/registerTools.js';
import type { ToolRuntimeDeps } from '../tools/types.js';
import { createDiscoveryMcpServer, createUserScopedMcpServer } from './mcpFactory.js';

export interface ReadinessSnapshot {
  configValid: boolean;
  schemaVerified: boolean;
  firebaseInitialized: boolean;
  namedDatabaseVerified: boolean;
  persistentStoresReady: boolean;
  dependencyReachable: boolean;
}

export interface AppDependencies {
  config: ServerConfig;
  oauth: OAuthService;
  tools: ToolRuntimeDeps;
  rateLimiter?: RateLimitStoreLike;
  readiness?: () => Promise<ReadinessSnapshot> | ReadinessSnapshot;
}

const ConfirmationDecisionBodySchema = z
  .object({
    confirmationId: z.string().min(1).max(128).optional(),
    tokenHash: z.string().min(1).max(128).optional(),
  })
  .strict()
  .refine(
    (v) => Boolean(v.confirmationId) !== Boolean(v.tokenHash),
    'Provide either confirmationId or tokenHash (not both).',
  );

function confirmationErrorStatus(err: unknown): number {
  if (err instanceof ConfirmationOwnershipError) return 403;
  if (err instanceof ConfirmationStateError) {
    if (err.status === 'not_found') return 404;
    if (err.status === 'expired') return 410;
    return 409;
  }
  return 403;
}

const DecisionFormSchema = z.object({
  csrf: z.string().min(16).max(128),
  decision: z.enum(['approve', 'reject']),
});

function isAllowedFormOrigin(req: Request, config: ServerConfig): boolean {
  const origin = req.headers.origin;
  if (!origin) return true; // Non-browser clients or same-origin older UAs omitting Origin
  try {
    const parsedOrigin = new URL(origin);
    const configuredOrigin = new URL(config.publicBaseUrl).origin;
    if (parsedOrigin.origin === configuredOrigin) return true;
    const reqHost = req.headers['x-forwarded-host'] ?? req.headers.host;
    if (typeof reqHost === 'string' && parsedOrigin.host === reqHost) return true;
    return false;
  } catch {
    return false;
  }
}

const PUBLIC_PAGE_CSP_HEADER =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const PUBLIC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../public');

function loadPublicHtml(filename: 'privacy.html' | 'terms.html' | 'support.html'): string | null {
  try {
    return fs.readFileSync(path.join(PUBLIC_DIR, filename), 'utf8');
  } catch {
    return null;
  }
}

function setConfirmationSecurityHeaders(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', SIGN_IN_CSP_HEADER);
}

export function createApp({
  config,
  oauth,
  tools,
  rateLimiter,
  readiness,
}: AppDependencies): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  const isProd = config.nodeEnv === 'production';

  const confirmSessionCookieOptions = {
    httpOnly: true,
    secure: isProd,
    sameSite: (isProd ? 'none' : 'lax') as 'none' | 'lax',
    ...(isProd ? { partitioned: true } : {}),
    path: '/confirmations',
  };

  const oauthStateCookieOptions = {
    httpOnly: true,
    secure: isProd,
    sameSite: (isProd ? 'none' : 'lax') as 'none' | 'lax',
    ...(isProd ? { partitioned: true } : {}),
    path: '/oauth/google',
  };

  app.use(express.json({ limit: '256kb' }));
  app.use(express.urlencoded({ extended: false, limit: '64kb' }));
  app.use(cookieParser());

  // Strict security headers and explicit CORS allowlist (never wildcard with Bearer auth)
  app.use((req: Request, res: Response, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    const origin = req.headers.origin;
    if (origin && config.allowedCorsOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Mcp-Session-Id');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
      res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    }
    next();
  });

  // Public liveness probe (exposes no secrets, IDs, credentials, or user data).
  // Preserves existing fields for backward compatibility.
  app.get('/health', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      status: 'ok',
      service: 'myplan-mcp-server',
      schemaConfigured: isSchemaVerificationActive(config.schemaVerified, MYPLAN_SCHEMA_MAPPING),
      toolCount: Object.keys(TOOL_PERMISSION_RULES).length,
    });
  });

  // Public readiness probe: verifies config validity, schema verification gate,
  // named Firestore database selection, and durable store availability without
  // leaking project IDs, database IDs, secrets, or infrastructure errors.
  app.get('/ready', async (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    const isProd = config.nodeEnv === 'production';
    const defaultSchemaActive = isSchemaVerificationActive(
      config.schemaVerified,
      MYPLAN_SCHEMA_MAPPING,
    );
    const hasNamedDatabase = Boolean(
      config.firestoreDatabaseId &&
        config.firestoreDatabaseId !== '(default)' &&
        config.firestoreDatabaseId === MYPLAN_SCHEMA_MAPPING.firestoreDatabaseId,
    );

    let snapshot: ReadinessSnapshot;
    try {
      snapshot = readiness
        ? await readiness()
        : {
            configValid: true,
            schemaVerified: defaultSchemaActive,
            firebaseInitialized: Boolean(config.firebaseProjectId),
            namedDatabaseVerified: hasNamedDatabase,
            persistentStoresReady: !isProd || Boolean(config.firebaseProjectId),
            dependencyReachable: true,
          };
    } catch {
      console.error('Readiness check error: dependency probe threw unexpectedly.');
      res.status(503).json({
        status: 'not_ready',
        reason: 'dependency_unavailable',
        service: 'myplan-mcp-server',
        checks: {
          config: 'ok',
          schemaVerified: defaultSchemaActive ? 'ok' : 'not_verified',
          firebaseAdmin: 'unavailable',
          namedDatabase: 'unavailable',
          persistentStores: 'unavailable',
          dependency: 'unavailable',
        },
      });
      return;
    }

    const requiresFirebase = isProd || Boolean(config.firebaseProjectId);
    const depsHealthy =
      !requiresFirebase ||
      (snapshot.firebaseInitialized &&
        snapshot.namedDatabaseVerified &&
        snapshot.persistentStoresReady &&
        snapshot.dependencyReachable);

    const checks = {
      config: snapshot.configValid ? 'ok' : 'invalid',
      schemaVerified: snapshot.schemaVerified ? 'ok' : 'not_verified',
      firebaseAdmin: !requiresFirebase
        ? 'skipped'
        : snapshot.firebaseInitialized
          ? 'ok'
          : 'unavailable',
      namedDatabase: !requiresFirebase
        ? 'skipped'
        : snapshot.namedDatabaseVerified
          ? 'ok'
          : 'invalid',
      persistentStores: !requiresFirebase
        ? 'skipped'
        : snapshot.persistentStoresReady
          ? 'ok'
          : 'unavailable',
      dependency: !requiresFirebase
        ? 'skipped'
        : snapshot.dependencyReachable
          ? 'ok'
          : 'unavailable',
    };

    if (!snapshot.configValid) {
      console.warn('Readiness check failed: invalid configuration', { checks });
      res.status(503).json({
        status: 'not_ready',
        reason: 'configuration_invalid',
        service: 'myplan-mcp-server',
        checks,
      });
      return;
    }

    if (!snapshot.schemaVerified) {
      console.warn('Readiness check failed: schema verification is false', { checks });
      res.status(503).json({
        status: 'not_ready',
        reason: 'schema_not_verified',
        service: 'myplan-mcp-server',
        checks,
      });
      return;
    }

    if (!depsHealthy) {
      const reason =
        requiresFirebase && !snapshot.namedDatabaseVerified
          ? 'configuration_invalid'
          : 'dependency_unavailable';
      console.warn('Readiness check failed', { reason, checks });
      res.status(503).json({
        status: 'not_ready',
        reason,
        service: 'myplan-mcp-server',
        checks,
      });
      return;
    }

    res.status(200).json({
      status: 'ready',
      service: 'myplan-mcp-server',
      checks,
    });
  });

  // Public OpenAI Apps domain ownership verification endpoint.
  // Returns ONLY the exact plain-text challenge token (no JSON/HTML/newline) with no auth.
  // Fails safely with 404 when unset or malformed without logging or echoing secrets/env names.
  app.get('/.well-known/openai-apps-challenge', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const token = config.openaiAppsChallengeToken;
    if (!isValidOpenAiChallengeToken(token)) {
      res.status(404).setHeader('Content-Type', 'text/plain; charset=utf-8').end('Not found');
      return;
    }
    res.status(200).setHeader('Content-Type', 'text/plain; charset=utf-8').end(token);
  });

  // Public legal and support pages served from standalone static HTML files in public/.
  const publicPages: Array<{ route: string; file: 'privacy.html' | 'terms.html' | 'support.html' }> =
    [
      { route: '/privacy', file: 'privacy.html' },
      { route: '/terms', file: 'terms.html' },
      { route: '/support', file: 'support.html' },
    ];
  for (const page of publicPages) {
    app.get(page.route, (_req: Request, res: Response) => {
      const html = loadPublicHtml(page.file);
      if (!html) {
        res
          .status(404)
          .setHeader('Cache-Control', 'no-store')
          .setHeader('Content-Type', 'text/plain; charset=utf-8')
          .end('Page unavailable');
        return;
      }
      res.setHeader('Cache-Control', 'public, max-age=300');
      res.setHeader('Content-Security-Policy', PUBLIC_PAGE_CSP_HEADER);
      res.status(200).setHeader('Content-Type', 'text/html; charset=utf-8').send(html);
    });
  }

  // OAuth 2.1 Authorization, Discovery, Token, Revocation endpoints
  // (also completes Google Sign-In verification for confirmation_review sessions).
  app.use(createOAuthRouter(oauth, config, tools.confirmations, rateLimiter));

  // Browser-based, Google-verified confirmation review flow.
  // GET NEVER mutates state and NEVER reveals private activity details prior to Google verification.
  app.get('/confirmations/review', async (req: Request, res: Response) => {
    setConfirmationSecurityHeaders(res);
    const rawToken = typeof req.query['token'] === 'string' ? req.query['token'] : undefined;

    try {
      if (rawToken) {
        const lookup = await tools.confirmations.getStatusByToken(rawToken);
        if (!lookup.exists || lookup.status === 'not_found') {
          res
            .status(404)
            .type('html')
            .send(
              renderConfirmationStatusPage({
                status: 'invalid',
                title: 'Confirmation link not found',
                message: 'This confirmation link is invalid or no longer exists.',
              }),
            );
          return;
        }

        if (lookup.status !== 'pending') {
          const titleByStatus: Record<string, string> = {
            approved: 'Already approved',
            rejected: 'Action rejected',
            consumed: 'Already used',
            expired: 'Confirmation expired',
          };
          const msgByStatus: Record<string, string> = {
            approved:
              'This confirmation has already been approved. Return to ChatGPT to complete the action before it expires.',
            rejected: 'This action was rejected and cancelled. Nothing was changed.',
            consumed: 'This single-use confirmation has already been used.',
            expired: 'This confirmation link has expired. Ask ChatGPT to try again if you still want to proceed.',
          };
          res
            .status(lookup.status === 'expired' || lookup.status === 'consumed' ? 410 : 200)
            .type('html')
            .send(
              renderConfirmationStatusPage({
                status: lookup.status,
                title: titleByStatus[lookup.status] ?? 'Confirmation unavailable',
                message: msgByStatus[lookup.status] ?? 'This confirmation can no longer be modified.',
              }),
            );
          return;
        }

        res.status(200).type('html').send(renderConfirmationVerifyPage({ rawToken }));
        return;
      }

      // Post-Google-Sign-In review screen (verified owner session cookie, no token in URL).
      const sessionCookie = req.cookies?.[CONFIRMATION_SESSION_COOKIE] as string | undefined;
      if (!sessionCookie) {
        res
          .status(401)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: 'expired',
              title: 'Verification session missing or expired',
              message: 'Please reopen the confirmation link from ChatGPT and sign in with Google again.',
            }),
          );
        return;
      }

      const session = await tools.confirmations.getReviewSession(sessionCookie);
      if (!session) {
        res.clearCookie(CONFIRMATION_SESSION_COOKIE, confirmSessionCookieOptions);
        res
          .status(401)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: 'expired',
              title: 'Verification session expired',
              message: 'Please reopen the confirmation link from ChatGPT and sign in with Google again.',
            }),
          );
        return;
      }

      const record = await tools.confirmations.getForOwnerByHash(
        session.tokenHash,
        session.firebaseUid,
      );

      if (record.status !== 'pending') {
        res.clearCookie(CONFIRMATION_SESSION_COOKIE, confirmSessionCookieOptions);
        await tools.confirmations.deleteReviewSession(sessionCookie);
        res
          .status(record.status === 'expired' || record.status === 'consumed' ? 410 : 200)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: record.status,
              title:
                record.status === 'approved'
                  ? 'Already approved'
                  : record.status === 'rejected'
                    ? 'Action rejected'
                    : record.status === 'consumed'
                      ? 'Already used'
                      : 'Confirmation expired',
              message:
                record.status === 'approved'
                  ? 'This action has already been approved. Return to ChatGPT to continue.'
                  : record.status === 'rejected'
                    ? 'This action was rejected and cancelled. Nothing was changed.'
                    : record.status === 'consumed'
                      ? 'This single-use confirmation has already been used.'
                      : 'This confirmation has expired. Ask ChatGPT to start a new request if needed.',
            }),
          );
        return;
      }

      res.status(200).type('html').send(
        renderConfirmationReviewPage({
          summary: record.summary,
          details: record.details,
          expiresAt: record.expiresAt,
          csrfToken: session.csrfToken,
        }),
      );
    } catch (err) {
      if (err instanceof ConfirmationOwnershipError) {
        res.clearCookie(CONFIRMATION_SESSION_COOKIE, confirmSessionCookieOptions);
        res
          .status(403)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: 'wrong_account',
              title: 'Wrong MyPlan account',
              message: 'This confirmation belongs to a different MyPlan account.',
            }),
          );
        return;
      }
      if (err instanceof ConfirmationStateError) {
        res
          .status(err.status === 'not_found' ? 404 : 410)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: err.status === 'not_found' ? 'invalid' : err.status,
              title: 'Confirmation unavailable',
              message: err.message,
            }),
          );
        return;
      }
      res
        .status(500)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'invalid',
            title: 'Unexpected error',
            message: 'Unable to load this confirmation right now.',
          }),
        );
    }
  });

  app.post('/confirmations/auth/start', async (req: Request, res: Response) => {
    setConfirmationSecurityHeaders(res);
    if (!isAllowedFormOrigin(req, config)) {
      res
        .status(403)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'invalid',
            title: 'Invalid request origin',
            message: 'Please start verification directly from your MyPlan confirmation link.',
          }),
        );
      return;
    }

    const body = req.body as Record<string, string | undefined>;
    const rawToken = typeof body['token'] === 'string' ? body['token'] : '';
    const lookup = await tools.confirmations.getStatusByToken(rawToken);
    if (!lookup.exists || !lookup.tokenHash || lookup.status !== 'pending') {
      res
        .status(lookup.status === 'not_found' ? 404 : 410)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: lookup.status === 'not_found' ? 'invalid' : lookup.status,
            title:
              lookup.status === 'expired'
                ? 'Confirmation expired'
                : 'Confirmation unavailable',
            message:
              lookup.status === 'expired'
                ? 'This confirmation link has expired. Ask ChatGPT to start a new request.'
                : 'This confirmation link is invalid or has already been processed.',
          }),
        );
      return;
    }

    try {
      const { googleAuthorizeUrl, browserNonce } =
        await oauth.startConfirmationGoogleVerification(lookup.tokenHash);
      res.cookie(OAUTH_STATE_COOKIE, browserNonce, {
        ...oauthStateCookieOptions,
        maxAge: 10 * 60 * 1000,
      });
      res.redirect(302, googleAuthorizeUrl);
    } catch (err) {
      res
        .status(err instanceof OAuthError ? err.statusCode : 500)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'invalid',
            title: 'Unable to start verification',
            message:
              err instanceof OAuthError
                ? err.message
                : 'Google Sign-In verification could not be started right now.',
          }),
        );
    }
  });

  app.post('/confirmations/decision', async (req: Request, res: Response) => {
    setConfirmationSecurityHeaders(res);
    if (!isAllowedFormOrigin(req, config)) {
      res
        .status(403)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'invalid',
            title: 'Invalid request origin',
            message: 'Request blocked for security reasons.',
          }),
        );
      return;
    }

    const sessionCookie = req.cookies?.[CONFIRMATION_SESSION_COOKIE] as string | undefined;
    const parsed = DecisionFormSchema.safeParse(req.body);
    if (!sessionCookie || !parsed.success) {
      res.clearCookie(CONFIRMATION_SESSION_COOKIE, confirmSessionCookieOptions);
      res
        .status(400)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'invalid',
            title: 'Invalid confirmation submission',
            message: 'Please reopen the confirmation link from ChatGPT and try again.',
          }),
        );
      return;
    }

    const session = await tools.confirmations.consumeReviewSession(sessionCookie, parsed.data.csrf);
    res.clearCookie(CONFIRMATION_SESSION_COOKIE, confirmSessionCookieOptions);
    if (!session) {
      res
        .status(403)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'expired',
            title: 'Session expired or invalid',
            message: 'Your confirmation session expired or was already used. Reopen the link to check status.',
          }),
        );
      return;
    }

    try {
      if (parsed.data.decision === 'approve') {
        await tools.confirmations.approveByHash(session.tokenHash, session.firebaseUid);
        res
          .status(200)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: 'approved',
              title: 'Action approved',
              message:
                'Your single-use approval is saved. Return to ChatGPT and tell it to proceed with the action.',
            }),
          );
        return;
      }

      await tools.confirmations.rejectByHash(session.tokenHash, session.firebaseUid);
      res
        .status(200)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'rejected',
            title: 'Action rejected',
            message: 'You cancelled this action. No changes were made to your MyPlan schedule.',
          }),
        );
    } catch (err) {
      if (err instanceof ConfirmationOwnershipError) {
        res
          .status(403)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: 'wrong_account',
              title: 'Wrong MyPlan account',
              message: 'This confirmation belongs to a different MyPlan account.',
            }),
          );
        return;
      }
      if (err instanceof ConfirmationStateError) {
        res
          .status(err.status === 'not_found' ? 404 : 410)
          .type('html')
          .send(
            renderConfirmationStatusPage({
              status: err.status === 'not_found' ? 'invalid' : err.status,
              title:
                err.status === 'expired'
                  ? 'Confirmation expired'
                  : err.status === 'consumed'
                    ? 'Already used'
                    : err.status === 'rejected'
                      ? 'Already rejected'
                      : 'Already processed',
              message: err.message,
            }),
          );
        return;
      }
      res
        .status(500)
        .type('html')
        .send(
          renderConfirmationStatusPage({
            status: 'invalid',
            title: 'Unable to record decision',
            message: 'An unexpected error occurred while saving your decision.',
          }),
        );
    }
  });

  // Bearer-authenticated confirmation endpoints (preserved for Android / API clients).
  // Only the owning authenticated Firebase UID can view, approve, or reject its own challenges.
  // GET /confirmations/pending returns SHA-256 `tokenHash` (and legacy alias `confirmationId`).
  // POST /confirmations/{approve,reject} accept either:
  //   - `{ tokenHash }`: explicit 64-char lowercase hex SHA-256 hash (never accepts raw `cfm_` tokens), or
  //   - `{ confirmationId }`: raw `cfm_...` token OR the `tokenHash` returned by GET /confirmations/pending.
  const authGate = requireBearerAuth(oauth, config);

  const handleConfirmationDecision =
    (decision: 'approve' | 'reject') => async (req: Request, res: Response) => {
      try {
        const { confirmationId, tokenHash } = ConfirmationDecisionBodySchema.parse(req.body);
        const uid = req.authUser!.firebaseUid;

        let result;
        if (tokenHash !== undefined) {
          if (!isValidConfirmationTokenHash(tokenHash)) {
            throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
          }
          result =
            decision === 'approve'
              ? await tools.confirmations.approveByHash(tokenHash, uid)
              : await tools.confirmations.rejectByHash(tokenHash, uid);
        } else if (confirmationId && isValidConfirmationTokenFormat(confirmationId)) {
          result =
            decision === 'approve'
              ? await tools.confirmations.approve(confirmationId, uid)
              : await tools.confirmations.reject(confirmationId, uid);
        } else if (confirmationId && isValidConfirmationTokenHash(confirmationId)) {
          result =
            decision === 'approve'
              ? await tools.confirmations.approveByHash(confirmationId, uid)
              : await tools.confirmations.rejectByHash(confirmationId, uid);
        } else {
          throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
        }

        res.json(result);
      } catch (err) {
        if (err instanceof z.ZodError) {
          res.status(400).json({ error: 'invalid_request', details: err.flatten() });
          return;
        }
        const status = confirmationErrorStatus(err);
        res.status(status).json({
          error:
            err instanceof ConfirmationStateError && err.status === 'not_found'
              ? 'confirmation_not_found'
              : err instanceof ConfirmationStateError && err.status === 'expired'
                ? 'confirmation_expired'
                : err instanceof ConfirmationStateError
                  ? 'confirmation_conflict'
                  : 'confirmation_denied',
          error_description:
            err instanceof Error ? err.message : `Unable to ${decision} confirmation.`,
        });
      }
    };

  app.get('/confirmations/pending', authGate, async (req: Request, res: Response) => {
    const pending = await tools.confirmations.getPendingForUser(req.authUser!.firebaseUid);
    res.json({ confirmations: pending });
  });

  app.post('/confirmations/approve', authGate, handleConfirmationDecision('approve'));

  app.post('/confirmations/reject', authGate, handleConfirmationDecision('reject'));

  // Stateless Streamable HTTP MCP endpoint (mixed auth).
  // - Discovery lifecycle (`initialize`, `notifications/initialized`, `ping`, `tools/list`)
  //   succeeds without a token using a discovery-only McpServer holding zero repository refs.
  // - An explicit invalid/expired/revoked/wrong-resource token is rejected with HTTP 401 on
  //   discovery/unknown methods and with `_meta["mcp/www_authenticate"]` on `tools/call`.
  // - Every protected `tools/call` strictly requires a valid OAuth 2.1 Bearer token bound to
  //   the canonical resource URI and executes in a fresh McpServer permanently scoped to
  //   that user's verified Firebase UID.
  const optionalAuthGate = optionalBearerAuth(oauth, config);
  const resourceMetadataUrl = getResourceMetadataUrl(config);
  const discoveryMethods = new Set([
    'initialize',
    'notifications/initialized',
    'ping',
    'tools/list',
  ]);
  const extractRpcId = (msg: unknown): string | number | null => {
    if (!msg || typeof msg !== 'object') return null;
    const rawId = (msg as { id?: unknown }).id;
    if (typeof rawId === 'string') return rawId;
    if (typeof rawId === 'number' && Number.isFinite(rawId)) return rawId;
    return null;
  };
  const isDiscoveryMessage = (msg: unknown): boolean => {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return false;
    const method = (msg as { method?: unknown }).method;
    return typeof method === 'string' && discoveryMethods.has(method);
  };

  app.post('/mcp', optionalAuthGate, async (req: Request, res: Response) => {
    const user = req.authUser;
    let mcpServer;

    if (!user) {
      const failure = req.authFailure ?? MISSING_TOKEN_FAILURE;
      const body = req.body as unknown;

      if (Array.isArray(body)) {
        const allDiscovery = body.length > 0 && body.every(isDiscoveryMessage);
        if (!allDiscovery || failure.code === 'invalid_token') {
          res.setHeader(
            'WWW-Authenticate',
            failure.code === 'invalid_token'
              ? `Bearer realm="myplan-mcp", error="invalid_token", resource_metadata="${resourceMetadataUrl}"`
              : `Bearer realm="myplan-mcp", resource_metadata="${resourceMetadataUrl}"`,
          );
          res.status(401).json({
            error: failure.code === 'invalid_token' ? 'invalid_token' : 'unauthorized',
            error_description: failure.errorDescription,
          });
          return;
        }
        mcpServer = createDiscoveryMcpServer(resourceMetadataUrl, failure);
      } else if (body && typeof body === 'object') {
        const method = (body as { method?: unknown }).method;
        if (method === 'tools/call') {
          const params = (body as { params?: unknown }).params;
          const toolName =
            params && typeof params === 'object' ? (params as { name?: unknown }).name : undefined;
          res.status(200).json({
            jsonrpc: '2.0',
            id: extractRpcId(body),
            result: buildMcpAuthChallengeResult(toolName, resourceMetadataUrl, failure),
          });
          return;
        }

        if (isDiscoveryMessage(body) && failure.code === 'missing_token') {
          mcpServer = createDiscoveryMcpServer(resourceMetadataUrl, failure);
        } else {
          res.setHeader(
            'WWW-Authenticate',
            failure.code === 'invalid_token'
              ? `Bearer realm="myplan-mcp", error="invalid_token", resource_metadata="${resourceMetadataUrl}"`
              : `Bearer realm="myplan-mcp", resource_metadata="${resourceMetadataUrl}"`,
          );
          res.status(401).json({
            error: failure.code === 'invalid_token' ? 'invalid_token' : 'unauthorized',
            error_description: failure.errorDescription,
          });
          return;
        }
      } else {
        res.setHeader(
          'WWW-Authenticate',
          failure.code === 'invalid_token'
            ? `Bearer realm="myplan-mcp", error="invalid_token", resource_metadata="${resourceMetadataUrl}"`
            : `Bearer realm="myplan-mcp", resource_metadata="${resourceMetadataUrl}"`,
        );
        res.status(401).json({
          error: failure.code === 'invalid_token' ? 'invalid_token' : 'unauthorized',
          error_description: failure.errorDescription,
        });
        return;
      }
    } else {
      mcpServer = createUserScopedMcpServer(user, tools, resourceMetadataUrl);
    }

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });

    res.on('close', () => {
      void transport.close();
      void mcpServer.close();
    });

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch {
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: 'Internal MCP transport error.',
          },
          id: null,
        });
      }
    }
  });

  app.get('/mcp', authGate, (_req: Request, res: Response) => {
    res.status(405).json({
      jsonrpc: '2.0',
      error: {
        code: -32000,
        message: 'Method not allowed in stateless Streamable HTTP mode. Use POST /mcp.',
      },
      id: null,
    });
  });

  app.delete('/mcp', authGate, (_req: Request, res: Response) => {
    res.status(200).json({ ok: true });
  });

  return app;
}
