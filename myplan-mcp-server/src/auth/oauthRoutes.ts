import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import type { ServerConfig } from '../config/env.js';
import { requireBearerAuth } from './middleware.js';
import { OAuthError, type OAuthService } from './oauthService.js';
import {
  SIGN_IN_CSP_HEADER,
  renderGoogleSignInPage,
  renderOAuthErrorPage,
} from './signInPage.js';

const STATE_COOKIE = 'myplan_oauth_state_nonce';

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

function handleOAuthError(res: Response, err: unknown): void {
  if (err instanceof OAuthError) {
    res.status(err.statusCode).json({
      error: err.oauthError,
      error_description: err.message,
    });
    return;
  }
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

export function createOAuthRouter(oauth: OAuthService, config: ServerConfig): Router {
  const router = Router();
  const isProd = config.nodeEnv === 'production';

  // Scoped strictly to /oauth/google so the CSRF nonce cookie is sent to both
  // POST /oauth/google/start and GET /oauth/google/callback, never to /mcp.
  const stateCookieOptions = {
    httpOnly: true,
    secure: isProd,
    sameSite: (isProd ? 'none' : 'lax') as 'none' | 'lax',
    ...(isProd ? { partitioned: true } : {}),
    path: '/oauth/google',
  };

  // RFC 8414 Authorization Server Metadata
  router.get('/.well-known/oauth-authorization-server', (_req: Request, res: Response) => {
    res.json(oauth.getAuthorizationServerMetadata());
  });

  // RFC 9728 Protected Resource Metadata
  router.get('/.well-known/oauth-protected-resource', (_req: Request, res: Response) => {
    res.json(oauth.getProtectedResourceMetadata());
  });

  // Dynamic Client Registration (RFC 7591) for ChatGPT / MCP clients
  router.post('/oauth/register', async (req: Request, res: Response) => {
    try {
      const parsed = RegisterClientSchema.parse(req.body);
      const client = await oauth.registerDynamicClient(parsed);
      res.status(201).json(client);
    } catch (err) {
      if (err instanceof z.ZodError) {
        res.status(400).json({ error: 'invalid_client_metadata', details: err.flatten() });
        return;
      }
      handleOAuthError(res, err);
    }
  });

  // OAuth 2.1 Authorization Endpoint -> renders dedicated Google Sign-In page
  router.get('/oauth/authorize', async (req: Request, res: Response) => {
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
      res
        .status(200)
        .type('html')
        .send(renderGoogleSignInPage({ clientName, scopes, pendingState }));
    } catch (err) {
      if (err instanceof z.ZodError) {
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
      handleOAuthError(res, err);
    }
  });

  // Triggered by the "Continue with Google" button on the dedicated Sign-In page.
  router.post('/oauth/google/start', async (req: Request, res: Response) => {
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
        const { redirectUrl } = await oauth.completeGoogleCallback(state, cookieNonce, code);
        res.redirect(302, redirectUrl);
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
  router.post('/oauth/token', async (req: Request, res: Response) => {
    const body = req.body as Record<string, string | undefined>;
    const grantType = body['grant_type'];
    const clientId = body['client_id'];
    const clientSecret = body['client_secret'];

    if (!clientId) {
      res.status(400).json({ error: 'invalid_request', error_description: 'client_id is required.' });
      return;
    }

    try {
      if (grantType === 'authorization_code') {
        if (!body['code'] || !body['redirect_uri'] || !body['code_verifier']) {
          throw new OAuthError(
            'invalid_request',
            'code, redirect_uri, and code_verifier are required.',
          );
        }
        const pair = await oauth.exchangeAuthorizationCode({
          code: body['code'],
          client_id: clientId,
          client_secret: clientSecret,
          redirect_uri: body['redirect_uri'],
          code_verifier: body['code_verifier'],
        });
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
        res.json(pair);
        return;
      }

      if (grantType === 'refresh_token') {
        if (!body['refresh_token']) {
          throw new OAuthError('invalid_request', 'refresh_token is required.');
        }
        const pair = await oauth.rotateRefreshToken({
          refresh_token: body['refresh_token'],
          client_id: clientId,
          client_secret: clientSecret,
        });
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
        res.json(pair);
        return;
      }

      throw new OAuthError('unsupported_grant_type', `Unsupported grant_type: ${String(grantType)}`);
    } catch (err) {
      handleOAuthError(res, err);
    }
  });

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
