import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import cookieParser from 'cookie-parser';
import express, { type Express, type Request, type Response } from 'express';
import { z } from 'zod';
import { requireBearerAuth } from '../auth/middleware.js';
import { createOAuthRouter } from '../auth/oauthRoutes.js';
import type { OAuthService } from '../auth/oauthService.js';
import type { ServerConfig } from '../config/env.js';
import { MYPLAN_SCHEMA_MAPPING } from '../firebase/schema.mapping.js';
import { TOOL_PERMISSION_RULES } from '../permissions/policy.js';
import type { ToolRuntimeDeps } from '../tools/types.js';
import { createUserScopedMcpServer } from './mcpFactory.js';

export interface AppDependencies {
  config: ServerConfig;
  oauth: OAuthService;
  tools: ToolRuntimeDeps;
}

const ApproveConfirmationSchema = z.object({
  confirmationId: z.string().min(1).max(128),
});

export function createApp({ config, oauth, tools }: AppDependencies): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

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

  // Public health check (exposes no secrets or user data)
  app.get('/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'myplan-mcp-server',
      schemaConfigured: MYPLAN_SCHEMA_MAPPING.configured && config.schemaVerified,
      toolCount: Object.keys(TOOL_PERMISSION_RULES).length,
    });
  });

  // OAuth 2.1 Authorization, Discovery, Token, Revocation endpoints
  app.use(createOAuthRouter(oauth, config));

  // User-facing approval routes for HIGH_IMPACT confirmation challenges.
  // Only the owning authenticated Firebase UID can view or approve its own challenges.
  const authGate = requireBearerAuth(oauth, config);

  app.get('/confirmations/pending', authGate, (req: Request, res: Response) => {
    const pending = tools.confirmations.getPendingForUser(req.authUser!.firebaseUid);
    res.json({ confirmations: pending });
  });

  app.post('/confirmations/approve', authGate, (req: Request, res: Response) => {
    try {
      const { confirmationId } = ApproveConfirmationSchema.parse(req.body);
      const result = tools.confirmations.approve(confirmationId, req.authUser!.firebaseUid);
      res.json(result);
    } catch (err) {
      if (err instanceof z.ZodError) {
        res.status(400).json({ error: 'invalid_request', details: err.flatten() });
        return;
      }
      res.status(403).json({
        error: 'confirmation_denied',
        error_description: err instanceof Error ? err.message : 'Unable to approve confirmation.',
      });
    }
  });

  // Stateless Streamable HTTP MCP endpoint.
  // Every request independently validates the OAuth 2.1 Bearer token and constructs
  // a fresh McpServer permanently bound to that user's verified Firebase UID.
  app.post('/mcp', authGate, async (req: Request, res: Response) => {
    const user = req.authUser!;
    const mcpServer = createUserScopedMcpServer(user, tools);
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
    } catch (err) {
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: err instanceof Error ? err.message : 'Internal MCP transport error',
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
