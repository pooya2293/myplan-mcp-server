import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { AuthenticatedUser } from '../auth/types.js';
import { registerMyPlanTools } from '../tools/registerTools.js';
import type { ToolRuntimeDeps } from '../tools/types.js';

export function createUserScopedMcpServer(
  auth: AuthenticatedUser,
  deps: ToolRuntimeDeps,
): McpServer {
  const server = new McpServer({
    name: 'myplan-mcp-server',
    version: '1.0.0',
  });

  registerMyPlanTools(server, { auth, deps });
  return server;
}
