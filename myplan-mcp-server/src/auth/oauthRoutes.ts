import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import type { ServerConfig } from '../config/env.js';
import { renderConfirmationStatusPage } from '../permissions/confirmationPage.js';
import {
  ConfirmationOwnershipError,
  ConfirmationStateError,
  type ConfirmationStoreLike,
} from '../permissions/confirmationStore.js';
import { requireBearerAuth } from './middleware.js';
import { OAuthError, type OAuthService } from './oauthService.js';
import {
  InMemoryRateLimitStore,
  createOAuthRateLimitMiddleware,
  type RateLimitStoreLike,
} from './rateLimiter.js';
import {
  SIGN_IN_CSP_HEADER,
  renderGoogleSignInPage,
  renderOAuthErrorPage,
} from './signInPage.js';

export const CONFIRMATION_SESSION_COOKIE = 'myplan_confirm_session';
export const OAUTH_STATE_COOKIE = 'myplan_oauth_state_nonce';
const STATE_COOKIE = OAUTH_STATE_COOKIE;

const RegisterClientSchema = z.object({
  client_name: z.string().max(120).optional(),
  redirect_uris: z.array(z.string().url()).min(1).max(10),
  token_endpoint_auth_method: z.enum(['none', 'client_secret_post']).optional(),
});

const AuthorizeQuerySchema = z.object({
  response_type: z.string(),
  client_id: z.string().min(1),
  redirect_uri: z.string().url(),
  state: z.string().min(8),
  code_challenge: z.string().min(43).max(128),
  code_challenge_method: z.string(),
  scope: z.string().optional(),
  resource: z.string().optional(),
});

type LoggedOAuthEndpoint = 'register' | 'authorize' | 'token';

type LoggedGrantType = 'authorization_code' | 'refresh_token' | 'unsupported' | 'missing';

interface OAuthDiagnosticState {
  requestId: string;
  endpoint: LoggedOAuthEndpoint;
  method: string;
  path: string;
  startedAt: number;
  outcome?: 'ok' | 'rejected' | 'error';
  validationResult?: 'valid' | 'invalid';
  grantType?: LoggedGrantType;
  errorType?: string;
  reason?: string;
}

const ALLOWED_OAUTH_ERROR_TYPES = new Set([
  'invalid_request',
  'invalid_client',
  'invalid_client_metadata',
  'invalid_redirect_uri',
  'invalid_grant',
  'invalid_scope',
  'invalid_target',
  'unsupported_response_type',
  'unsupported_grant_type',
  'access_denied',
  'temporarily_unavailable',
  'rate_limit_exceeded',
  'server_error',
]);

function toSafeOAuthErrorType(value: unknown): string {
  return typeof value === 'string' && ALLOWED_OAUTH_ERROR_TYPES.has(value)
    ? value
    : 'server_error';
}

function getSafeRegisterReason(errorType: string): string {
  switch (errorType) {
    case 'invalid_redirect_uri':
      return 'redirect_uri_not_allowed';
    case 'invalid_client_metadata':
      return 'invalid_client_metadata';
    case 'temporarily_unavailable':
      return 'client_limit_reached';
    case 'invalid_request':
      return 'registration_request_rejected';
    case 'rate_limit_exceeded':
      return 'rate_limit_exceeded';
    default:
      return 'unexpected_error';
  }
}

const ALLOWED_TOKEN_REASONS = new Set([
  'ok',
  'idempotent_retry',
  'client_id_missing',
  'client_not_found',
  'client_secret_invalid',
  'refresh_token_missing',
  'refresh_token_not_found',
  'refresh_token_client_mismatch',
  'refresh_token_expired',
  'refresh_token_reuse',
  'account_link_revoked',
  'firebase_check_failed',
  'resource_mismatch',
  'auth_code_invalid',
  'pkce_failed',
  'unsupported_grant_type',
  'rate_limit_exceeded',
  'unexpected_error',
]);

function toSafeTokenReason(value: unknown, fallbackErrorType?: string): string {
  if (typeof value === 'string' && ALLOWED_TOKEN_REASONS.has(value)) {
    return value;
  }
  if (fallbackErrorType === 'rate_limit_exceeded') return 'rate_limit_exceeded';
  return 'unexpected_error';
}

function toSafeGrantType(raw: unknown): LoggedGrantType {
  if (raw === 'authorization_code') return 'authorization_code';
  if (raw === 'refresh_token') return 'refresh_token';
  if (typeof raw === 'string' && raw.length > 0) return 'unsupported';
  return 'missing';
}

function getOAuthDiagnostic(res: Response): OAuthDiagnosticState | undefined {
  return res.locals['oauthDiagnostic'] as OAuthDiagnosticState | undefined;
}

function recordOAuthDiagnostic(
  res: Response,
  patch: Partial<
    Pick<
      OAuthDiagnosticState,
      'outcome' | 'validationResult' | 'grantType' | 'errorType' | 'reason'
    >
  >,
): void {
  const state = getOAuthDiagnostic(res);
  if (!state) return;
  Object.assign(state, patch);
}

function attachOAuthDiagnostics(
  endpoint: LoggedOAuthEndpoint,
  routePath: string,
): (req: Request, res: Response, next: () => void) => void {
  return (req: Request, res: Response, next: () => void) => {
    const state: OAuthDiagnosticState = {
      requestId: crypto.randomUUID(),
      endpoint,
      method: req.method,
      path: routePath,
      startedAt: Date.now(),
    };
    res.locals['oauthDiagnostic'] = state;

    console.info('OAuth request received', {
      requestId: state.requestId,
      method: state.method,
      path: state.path,
    });

    res.on('finish', () => {
      const status = res.statusCode;
      const durationMs = Math.max(0, Date.now() - state.startedAt);
      const errorType =
        state.errorType ?? (status === 429 ? 'rate_limit_exceeded' : undefined);
      const outcome =
        state.outcome ?? (status >= 500 ? 'error' : status >= 400 ? 'rejected' : 'ok');

      const entry: Record<string, string | number> = {
        requestId: state.requestId,
        method: state.method,
        path: state.path,
        status,
        durationMs,
        outcome,
      };
      if (state.endpoint === 'authorize' && state.validationResult) {
        entry['validationResult'] = state.validationResult;
      }
      if (state.endpoint === 'token' && state.grantType) {
        entry['grantType'] = state.grantType;
      }
      if (errorType) {
        entry['errorType'] = errorType;
      }
      if (state.endpoint === 'register' || state.endpoint === 'token') {
        const reason = state.reason ?? (status === 429 ? 'rate_limit_exceeded' : undefined);
        if (reason) {
          entry['reason'] = reason;
        }
      }

      if (status >= 500) {
        console.error('OAuth request completed', entry);
      } else if (status >= 400) {
        console.warn('OAuth request completed', entry);
      } else {
        console.info('OAuth request completed', entry);
      }
    });

    next();
  };
}

function handleOAuthError(res: Response, err: unknown): void {
  const endpoint = getOAuthDiagnostic(res)?.endpoint;
  if (err instanceof OAuthError) {
    const safeErrorType = toSafeOAuthErrorType(err.oauthError);
    recordOAuthDiagnostic(res, {
      outcome: err.statusCode >= 500 ? 'error' : 'rejected',
      errorType: safeErrorType,
      reason:
        endpoint === 'register'
          ? getSafeRegisterReason(safeErrorType)
          : endpoint === 'token'
            ? toSafeTokenReason(err.diagnosticReason, safeErrorType)
            : undefined,
    });
    res.status(err.statusCode).json({
      error: err.oauthError,
      error_description: err.message,
    });
    return;
  }
  recordOAuthDiagnostic(res, {
    outcome: 'error',
    errorType: 'server_error',
    reason:
      endpoint === 'register' || endpoint === 'token' ? 'unexpected_error' : undefined,
  });
  res.status(500).json({
    error: 'server_error',
    error_description: 'An unexpected OAuth error occurred.',
  });
}

function prefersHtml(req: Request): boolean {
  const accept = req.headers.accept ?? '';
  return accept.includes('text/html');
}

function sendBrowserOrJsonError(
  req: Request,
  res: Response,
  statusCode: number,
  oauthError: string,
  title: string,
  message: string,
): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  if (prefersHtml(req)) {
    res.setHeader('Content-Security-Policy', SIGN_IN_CSP_HEADER);
    res.status(statusCode).type('html').send(renderOAuthErrorPage({ title, message }));
    return;
  }
  res.status(statusCode).json({
    error: oauthError,
    error_description: message,
  });
}

export function createOAuthRouter(
  oauth: OAuthService,
  config: ServerConfig,
  confirmations?: ConfirmationStoreLike,
  rateLimitStore?: RateLimitStoreLike,
): Router {
  const router = Router();
  const isProd = config.nodeEnv === 'production';
  const limiterStore = rateLimitStore ?? new InMemoryRateLimitStore();

  const registerLimiter = createOAuthRateLimitMiddleware({
    store: limiterStore,
    bucket: 'register',
    limit: config.rateLimitRegisterPerHour,
    windowSeconds: 3600,
  });
  const authorizeLimiter = createOAuthRateLimitMiddleware({
    store: limiterStore,
    bucket: 'authorize',
    limit: config.rateLimitAuthorizePerMin,
    windowSeconds: 60,
  });
  const tokenLimiter = createOAuthRateLimitMiddleware({
    store: limiterStore,
    bucket: 'token',
    limit: config.rateLimitTokenPerMin,
    windowSeconds: 60,
    includeClientId: true,
  });
  const googleAuthLimiter = createOAuthRateLimitMiddleware({
    store: limiterStore,
    bucket: 'google_auth',
    limit: config.rateLimitGooglePerMin,
    windowSeconds: 60,
  });

  // Scoped strictly to /oauth/google so the CSRF nonce cookie is sent to both
  // POST /oauth/google/start and GET /oauth/google/callback, never to /mcp.
  const stateCookieOptions = {
    httpOnly: true,
    secure: isProd,
    sameSite: (isProd ? 'none' : 'lax') as 'none' | 'lax',
    ...(isProd ? { partitioned: true } : {}),
    path: '/oauth/google',
  };

  const confirmSessionCookieOptions = {
    httpOnly: true,
    secure: isProd,
    sameSite: (isProd ? 'none' : 'lax') as 'none' | 'lax',
    ...(isProd ? { partitioned: true } : {}),
    path: '/confirmations',
  };

  // RFC 8414 Authorization Server Metadata
  router.get('/.well-known/oauth-authorization-server', (_req: Request, res: Response) => {
    res.json(oauth.getAuthorizationServerMetadata());
  });

  // OpenID Connect Discovery Metadata (publishes UserInfo & openid/email scopes)
  router.get('/.well-known/openid-configuration', (_req: Request, res: Response) => {
    res.json(oauth.getOpenIdConfiguration());
  });

  // RFC 9728 Protected Resource Metadata (root + path-scoped /mcp discovery)
  router.get(
    ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'],
    (_req: Request, res: Response) => {
      res.json(oauth.getProtectedResourceMetadata());
    },
  );

  // OpenID Connect UserInfo Endpoint (returns opaque pairwise sub; email & email_verified only with email scope)
  const userInfoHandler = (req: Request, res: Response) => {
    const user = req.authUser!;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    if (!user.scopes.includes('openid')) {
      res.setHeader(
        'WWW-Authenticate',
        'Bearer realm="myplan-mcp", error="insufficient_scope", scope="openid"',
      );
      res.status(403).json({
        error: 'insufficient_scope',
        error_description: 'Access token is missing required scope "openid".',
      });
      return;
    }
    res.status(200).json(oauth.buildUserInfoResponse(user));
  };
  router.get('/oauth/userinfo', requireBearerAuth(oauth, config), userInfoHandler);
  router.post('/oauth/userinfo', requireBearerAuth(oauth, config), userInfoHandler);

  // Dynamic Client Registration (RFC 7591) for ChatGPT / MCP clients
  router.post(
    '/oauth/register',
    attachOAuthDiagnostics('register', '/oauth/register'),
    registerLimiter,
    async (req: Request, res: Response) => {
      try {
        const parsed = RegisterClientSchema.parse(req.body);
        const client = await oauth.registerDynamicClient(parsed);
        recordOAuthDiagnostic(res, { outcome: 'ok' });
        res.status(201).json(client);
      } catch (err) {
        if (err instanceof z.ZodError) {
          recordOAuthDiagnostic(res, {
            outcome: 'rejected',
            errorType: 'invalid_client_metadata',
            reason: 'invalid_client_metadata',
          });
          res.status(400).json({ error: 'invalid_client_metadata', details: err.flatten() });
          return;
        }
        handleOAuthError(res, err);
      }
    },
  );

  // OAuth 2.1 Authorization Endpoint -> renders dedicated Google Sign-In page
  router.get(
    '/oauth/authorize',
    attachOAuthDiagnostics('authorize', '/oauth/authorize'),
    authorizeLimiter,
    async (req: Request, res: Response) => {
      try {
        const parsed = AuthorizeQuerySchema.parse(req.query);
        const { client, scopes } = await oauth.validateAuthorizeRequest(parsed);
        const { pendingState, browserNonce, clientName } = await oauth.createPendingGoogleLogin({
          clientId: client.clientId,
          clientName: client.clientName,
          redirectUri: parsed.redirect_uri,
          clientState: parsed.state,
          codeChallenge: parsed.code_challenge,
          scopes,
          resource: parsed.resource,
        });

        res.cookie(STATE_COOKIE, browserNonce, {
          ...stateCookieOptions,
          maxAge: 10 * 60 * 1000,
        });
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Content-Security-Policy', SIGN_IN_CSP_HEADER);
        recordOAuthDiagnostic(res, { validationResult: 'valid', outcome: 'ok' });
        res
          .status(200)
          .type('html')
          .send(renderGoogleSignInPage({ clientName, scopes, pendingState }));
      } catch (err) {
        if (err instanceof z.ZodError) {
          recordOAuthDiagnostic(res, {
            validationResult: 'invalid',
            outcome: 'rejected',
            errorType: 'invalid_request',
          });
          sendBrowserOrJsonError(
            req,
            res,
            400,
            'invalid_request',
            'Invalid authorization request',
            'The connection request is missing required OAuth parameters.',
          );
          return;
        }
        if (err instanceof OAuthError) {
          recordOAuthDiagnostic(res, {
            validationResult: 'invalid',
            outcome: err.statusCode >= 500 ? 'error' : 'rejected',
            errorType: toSafeOAuthErrorType(err.oauthError),
          });
          sendBrowserOrJsonError(
            req,
            res,
            err.statusCode,
            err.oauthError,
            'Unable to start sign-in',
            err.message,
          );
          return;
        }
        recordOAuthDiagnostic(res, {
          validationResult: 'invalid',
          outcome: 'error',
          errorType: 'server_error',
        });
        handleOAuthError(res, err);
      }
    },
  );

  // Triggered by the "Continue with Google" button on the dedicated Sign-In page.
  router.post('/oauth/google/start', googleAuthLimiter, async (req: Request, res: Response) => {
    const body = req.body as Record<string, string | undefined>;
    const state = typeof body['state'] === 'string' ? body['state'] : undefined;
    const cookieNonce = (req.cookies?.[STATE_COOKIE] as string | undefined) ?? undefined;

    if (!state || !cookieNonce) {
      res.clearCookie(STATE_COOKIE, stateCookieOptions);
      sendBrowserOrJsonError(
        req,
        res,
        400,
        'invalid_request',
        'Sign-in session missing',
        'Your sign-in session could not be verified. Please return to ChatGPT and try connecting again.',
      );
      return;
    }

    try {
      const googleAuthorizeUrl = await oauth.buildGoogleAuthorizeUrlForPending(state, cookieNonce);
      res.redirect(302, googleAuthorizeUrl);
    } catch (err) {
      res.clearCookie(STATE_COOKIE, stateCookieOptions);
      if (err instanceof OAuthError) {
        sendBrowserOrJsonError(
          req,
          res,
          err.statusCode,
          err.oauthError,
          'Unable to continue with Google',
          err.message,
        );
        return;
      }
      handleOAuthError(res, err);
    }
  });

  // Google Sign-In Callback -> verifies Google identity, looks up existing Firebase UID
  router.get(
    ['/oauth/google/callback', '/oauth/google/callback/'],
    googleAuthLimiter,
    async (req: Request, res: Response) => {
      const error = typeof req.query['error'] === 'string' ? req.query['error'] : undefined;
      const code = typeof req.query['code'] === 'string' ? req.query['code'] : undefined;
      const state = typeof req.query['state'] === 'string' ? req.query['state'] : undefined;
      const cookieNonce = (req.cookies?.[STATE_COOKIE] as string | undefined) ?? undefined;

      res.clearCookie(STATE_COOKIE, stateCookieOptions);

      if (error || !code || !state || !cookieNonce) {
        sendBrowserOrJsonError(
          req,
          res,
          400,
          'access_denied',
          'Google Sign-In canceled',
          error || 'Missing OAuth code, state, or browser binding cookie.',
        );
        return;
      }

      try {
        const result = await oauth.completeGoogleCallback(state, cookieNonce, code);
        if (result.kind === 'confirmation_review') {
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('Pragma', 'no-cache');
          res.setHeader('Referrer-Policy', 'no-referrer');
          res.setHeader('Content-Security-Policy', SIGN_IN_CSP_HEADER);

          if (!confirmations || !result.firebaseUid || !result.confirmationTokenHash) {
            res
              .status(500)
              .type('html')
              .send(
                renderConfirmationStatusPage({
                  status: 'invalid',
                  title: 'Confirmation unavailable',
                  message: 'Unable to verify this confirmation request right now.',
                }),
              );
            return;
          }

          try {
            // Confirm strict ownership before issuing the short-lived review session cookie.
            await confirmations.getForOwnerByHash(result.confirmationTokenHash, result.firebaseUid);
          } catch (err) {
            if (err instanceof ConfirmationOwnershipError) {
              res
                .status(403)
                .type('html')
                .send(
                  renderConfirmationStatusPage({
                    status: 'wrong_account',
                    title: 'Wrong MyPlan account',
                    message:
                      'You signed in with a different MyPlan account than the one that requested this action. No details were disclosed and nothing was approved.',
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
                        : 'Confirmation unavailable',
                    message: err.message,
                  }),
                );
              return;
            }
            throw err;
          }

          const session = await confirmations.createReviewSession({
            firebaseUid: result.firebaseUid,
            tokenHash: result.confirmationTokenHash,
            ttlSeconds: config.confirmationTokenTtlSeconds,
          });
          res.cookie(CONFIRMATION_SESSION_COOKIE, session.rawSessionToken, {
            ...confirmSessionCookieOptions,
            maxAge: config.confirmationTokenTtlSeconds * 1000,
          });
          res.redirect(302, '/confirmations/review');
          return;
        }

        if (!result.redirectUrl) {
          throw new OAuthError('server_error', 'Missing OAuth redirect target.', 500);
        }
        res.redirect(302, result.redirectUrl);
      } catch (err) {
        if (err instanceof OAuthError) {
          sendBrowserOrJsonError(
            req,
            res,
            err.statusCode,
            err.oauthError,
            'Connection rejected',
            err.message,
          );
          return;
        }
        sendBrowserOrJsonError(
          req,
          res,
          500,
          'server_error',
          'Unexpected error',
          'An unexpected error occurred while verifying your account.',
        );
      }
    },
  );

  // OAuth 2.1 Token Endpoint (supports authorization_code with PKCE and rotating refresh_token)
  router.post(
    '/oauth/token',
    attachOAuthDiagnostics('token', '/oauth/token'),
    tokenLimiter,
    async (req: Request, res: Response) => {
      const body = req.body as Record<string, string | undefined>;
      const grantType = body['grant_type'];
      const clientId = body['client_id'];
      const clientSecret = body['client_secret'];
      recordOAuthDiagnostic(res, { grantType: toSafeGrantType(grantType) });

      if (!clientId) {
        recordOAuthDiagnostic(res, {
          outcome: 'rejected',
          errorType: 'invalid_request',
          reason: 'client_id_missing',
        });
        res.status(400).json({ error: 'invalid_request', error_description: 'client_id is required.' });
        return;
      }

      try {
        if (grantType === 'authorization_code') {
          if (!body['code'] || !body['redirect_uri'] || !body['code_verifier']) {
            throw new OAuthError(
              'invalid_request',
              'code, redirect_uri, and code_verifier are required.',
              400,
              'auth_code_invalid',
            );
          }
          const pair = await oauth.exchangeAuthorizationCode({
            code: body['code'],
            client_id: clientId,
            client_secret: clientSecret,
            redirect_uri: body['redirect_uri'],
            code_verifier: body['code_verifier'],
            resource: body['resource'],
          });
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('Pragma', 'no-cache');
          recordOAuthDiagnostic(res, { outcome: 'ok', reason: 'ok' });
          res.json(pair);
          return;
        }

        if (grantType === 'refresh_token') {
          if (!body['refresh_token']) {
            throw new OAuthError(
              'invalid_request',
              'refresh_token is required.',
              400,
              'refresh_token_missing',
            );
          }
          let tokenOutcomeReason: 'ok' | 'idempotent_retry' = 'ok';
          const pair = await oauth.rotateRefreshToken(
            {
              refresh_token: body['refresh_token'],
              client_id: clientId,
              client_secret: clientSecret,
              resource: body['resource'],
            },
            {
              onOutcomeReason: (reason) => {
                tokenOutcomeReason = reason;
              },
            },
          );
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('Pragma', 'no-cache');
          recordOAuthDiagnostic(res, { outcome: 'ok', reason: tokenOutcomeReason });
          res.json(pair);
          return;
        }

        throw new OAuthError(
          'unsupported_grant_type',
          'Unsupported grant_type.',
          400,
          'unsupported_grant_type',
        );
      } catch (err) {
        handleOAuthError(res, err);
      }
    },
  );

  // RFC 7009 Token Revocation Endpoint
  router.post('/oauth/revoke', async (req: Request, res: Response) => {
    const body = req.body as Record<string, string | undefined>;
    const token = body['token'];
    if (token) {
      await oauth.revoke(token);
    }
    // Per RFC 7009, always respond 200 OK even if token was unknown/already revoked.
    res.status(200).json({ ok: true });
  });

  // Authenticated self-revocation endpoint for disconnecting all ChatGPT sessions
  router.post(
    '/oauth/revoke-all',
    requireBearerAuth(oauth, config),
    async (req: Request, res: Response) => {
      const revokedCount = await oauth.revokeAllForUser(req.authUser!.firebaseUid);
      res.status(200).json({ ok: true, revoked_tokens: revokedCount });
    },
  );

  return router;
}
