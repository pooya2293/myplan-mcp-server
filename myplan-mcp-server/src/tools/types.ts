import type { AuthenticatedUser } from '../auth/types.js';
import type { MyPlanRepository } from '../firebase/repository.js';
import type { ConfirmationStore } from '../permissions/confirmationStore.js';
import type { UserTimezoneStore } from '../preferences/timezoneStore.js';
import type { IdempotencyStore } from '../validation/idempotency.js';

export interface ToolRuntimeDeps {
  repository: MyPlanRepository;
  confirmations: ConfirmationStore;
  idempotency: IdempotencyStore;
  timezones: UserTimezoneStore;
}

export interface ToolExecutionContext {
  auth: AuthenticatedUser;
  deps: ToolRuntimeDeps;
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
    expiresAt?: string;
    summary?: string;
  };
}
