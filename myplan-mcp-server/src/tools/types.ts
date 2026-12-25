import type { AuthFailureInfo } from '../auth/middleware.js';
import type { AuthenticatedUser } from '../auth/types.js';
import type { MyPlanRepository } from '../firebase/repository.js';
import type { ConfirmationStoreLike } from '../permissions/confirmationStore.js';
import type { TimezoneStoreLike } from '../preferences/timezoneStore.js';
import type { IdempotencyStoreLike } from '../validation/idempotency.js';

export interface ToolRuntimeDeps {
  repository: MyPlanRepository;
  confirmations: ConfirmationStoreLike;
  idempotency: IdempotencyStoreLike;
  timezones: TimezoneStoreLike;
}

export interface ToolExecutionContext {
  auth: AuthenticatedUser;
  deps: ToolRuntimeDeps;
}

export interface McpServerToolContext {
  auth: AuthenticatedUser | null;
  deps?: ToolRuntimeDeps;
  authFailure?: AuthFailureInfo;
  resourceMetadataUrl: string;
}

export interface McpToolEnvelope<T = unknown> {
  ok: boolean;
  tool: string;
  permissionCategory: 'READ_ONLY' | 'SCHEDULING_WRITE' | 'HIGH_IMPACT';
  deduplicated?: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
    confirmationId?: string;
    confirmationUrl?: string;
    expiresAt?: string;
    summary?: string;
  };
}
