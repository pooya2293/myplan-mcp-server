import type { NextFunction, Request, Response } from 'express';
import type { ServerConfig } from '../config/env.js';
import type { OAuthService } from './oauthService.js';
import type { AuthenticatedUser } from './types.js';

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthenticatedUser;
    }
  }
}

export function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+([A-Za-z0-9\-._~+/]+=*)$/.exec(authHeader.trim());
  return match?.[1] ?? null;
}

export function requireBearerAuth(oauth: OAuthService, config: ServerConfig) {
  const resourceMetadataUrl = `${config.publicBaseUrl}/.well-known/oauth-protected-resource/mcp`;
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
          error_description: 'Access token is invalid, expired, revoked, or issued for another resource.',
        });
        return;
      }

      req.authUser = user;
      next();
    } catch {
      res.status(500).json({
        error: 'server_error',
        error_description: 'Unable to validate access token.',
      });
    }
  };
}
