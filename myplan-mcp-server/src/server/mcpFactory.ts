import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { AuthFailureInfo } from '../auth/middleware.js';
import type { AuthenticatedUser } from '../auth/types.js';
import { registerMyPlanTools } from '../tools/registerTools.js';
import type { ToolRuntimeDeps } from '../tools/types.js';

const SERVER_INFO = {
  name: 'myplan-mcp-server',
  version: '1.0.0',
} as const;

/**
 * Discovery-only MCP server for unauthenticated `initialize` and `tools/list`.
 * Holds zero references to Firebase, repositories, or any user-data store.
 */
export function createDiscoveryMcpServer(
  resourceMetadataUrl: string,
  authFailure?: AuthFailureInfo,
): McpServer {
  const server = new McpServer(SERVER_INFO);
  registerMyPlanTools(server, {
    auth: null,
    deps: undefined,
    authFailure,
    resourceMetadataUrl,
  });
  return server;
}

export function createUserScopedMcpServer(
  auth: AuthenticatedUser,
  deps: ToolRuntimeDeps,
  resourceMetadataUrl: string,
): McpServer {
  const server = new McpServer(SERVER_INFO);
  registerMyPlanTools(server, { auth, deps, resourceMetadataUrl });
  return server;
}
