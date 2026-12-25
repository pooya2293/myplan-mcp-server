import type { NextFunction, Request, Response } from 'express';
import type { ServerConfig } from '../config/env.js';
import type { OAuthService } from './oauthService.js';
import type { AuthenticatedUser } from './types.js';

export type AuthFailureCode = 'missing_token' | 'invalid_token';

export interface AuthFailureInfo {
  code: AuthFailureCode;
  oauthError: 'invalid_token' | 'insufficient_scope';
  errorDescription: string;
}

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthenticatedUser;
      authFailure?: AuthFailureInfo;
    }
  }
}

export const MISSING_TOKEN_FAILURE: AuthFailureInfo = {
  code: 'missing_token',
  oauthError: 'invalid_token',
  errorDescription: 'Authentication required. Connect your MyPlan account.',
};

export const MALFORMED_TOKEN_FAILURE: AuthFailureInfo = {
  code: 'invalid_token',
  oauthError: 'invalid_token',
  errorDescription: 'Malformed Bearer access token.',
};

export const INVALID_TOKEN_FAILURE: AuthFailureInfo = {
  code: 'invalid_token',
  oauthError: 'invalid_token',
  errorDescription:
    'Access token is invalid, expired, revoked, or issued for another resource.',
};

function sanitizeAuthHeaderValue(value: string): string {
  return value.replace(/[\r\n"\\]+/g, ' ').trim();
}

export function getResourceMetadataUrl(config: ServerConfig): string {
  return `${config.publicBaseUrl}/.well-known/oauth-protected-resource/mcp`;
}

export function buildMcpWwwAuthenticateChallenge(
  resourceMetadataUrl: string,
  failure: AuthFailureInfo,
  requiredScope?: string,
): string {
  const safeMetaUrl = sanitizeAuthHeaderValue(resourceMetadataUrl);
  const safeDescription = sanitizeAuthHeaderValue(failure.errorDescription);
  const parts = [`resource_metadata="${safeMetaUrl}"`, `error="${failure.oauthError}"`];
  if (requiredScope) {
    parts.push(`scope="${sanitizeAuthHeaderValue(requiredScope)}"`);
  }
  parts.push(`error_description="${safeDescription}"`);
  return `Bearer ${parts.join(', ')}`;
}

export function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+([A-Za-z0-9\-._~+/]+=*)$/.exec(authHeader.trim());
  return match?.[1] ?? null;
}

/**
 * Non-blocking Bearer authentication middleware for mixed-auth MCP endpoints.
 * - Leaves `req.authUser` undefined and sets `req.authFailure` when no token is sent
 *   or when the supplied token is malformed/invalid/expired/revoked/wrong-resource.
 * - Never grants an unauthenticated request a user context.
 */
export function optionalBearerAuth(oauth: OAuthService, config: ServerConfig) {
  const expectedResource = oauth.getCanonicalResourceUri();
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const rawHeader = req.headers.authorization;
    if (rawHeader === undefined || rawHeader.trim().length === 0) {
      req.authUser = undefined;
      req.authFailure = MISSING_TOKEN_FAILURE;
      next();
      return;
    }

    const token = extractBearerToken(rawHeader);
    if (!token) {
      req.authUser = undefined;
      req.authFailure = MALFORMED_TOKEN_FAILURE;
      next();
      return;
    }

    try {
      const user = await oauth.validateAccessToken(token, expectedResource);
      if (!user) {
        req.authUser = undefined;
        req.authFailure = INVALID_TOKEN_FAILURE;
        next();
        return;
      }

      req.authUser = user;
      req.authFailure = undefined;
      next();
    } catch {
      res.status(500).json({
        error: 'server_error',
        error_description: 'Unable to validate access token.',
      });
    }
  };
}

export function requireBearerAuth(oauth: OAuthService, config: ServerConfig) {
  const resourceMetadataUrl = getResourceMetadataUrl(config);
  const expectedResource = oauth.getCanonicalResourceUri();
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const token = extractBearerToken(req.headers.authorization);
    if (!token) {
      res.setHeader(
        'WWW-Authenticate',
        `Bearer realm="myplan-mcp", resource_metadata="${resourceMetadataUrl}"`,
      );
      res.status(401).json({
        error: 'unauthorized',
        error_description: 'Missing or malformed Bearer access token.',
      });
      return;
    }

    try {
      const user = await oauth.validateAccessToken(token, expectedResource);
      if (!user) {
        res.setHeader(
          'WWW-Authenticate',
          `Bearer realm="myplan-mcp", error="invalid_token", resource_metadata="${resourceMetadataUrl}"`,
        );
        res.status(401).json({
          error: 'invalid_token',
          error_description: INVALID_TOKEN_FAILURE.errorDescription,
        });
        return;
      }

      req.authUser = user;
      req.authFailure = undefined;
      next();
    } catch {
      res.status(500).json({
        error: 'server_error',
        error_description: 'Unable to validate access token.',
      });
    }
  };
}
