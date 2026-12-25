import { hashOperationPayload } from '../permissions/policy.js';

interface CachedResponse {
  payloadHash: string;
  result: unknown;
  expiresAt: number;
}

export class IdempotencyConflictError extends Error {
  public readonly code = 'IDEMPOTENCY_CONFLICT';
  constructor(idempotencyKey: string) {
    super(
      `Idempotency key "${idempotencyKey}" was already used with a different request payload.`,
    );
    this.name = 'IdempotencyConflictError';
  }
}

export class IdempotencyInProgressError extends Error {
  public readonly code = 'IDEMPOTENCY_IN_PROGRESS';
  constructor(idempotencyKey: string) {
    super(
      `A request with idempotency key "${idempotencyKey}" is currently in progress. Please retry shortly.`,
    );
    this.name = 'IdempotencyInProgressError';
  }
}

export interface IdempotencyExecuteParams<T> {
  firebaseUid: string;
  toolName: string;
  idempotencyKey: string;
  payload: unknown;
  run: () => Promise<T>;
}

export interface IdempotencyStoreLike {
  executeOnce<T>(params: IdempotencyExecuteParams<T>): Promise<{ result: T; deduplicated: boolean }>;
  purgeExpired(now?: number): Promise<void>;
}

/**
 * Duplicate-request protection scoped strictly to (firebaseUid, toolName, idempotencyKey).
 * Prevents retries from creating duplicate Firestore activities or daily plans.
 *
 * In-memory implementation is used for local dev (when FIREBASE_PROJECT_ID is unset) and tests.
 * Production uses `FirestoreIdempotencyStore` for multi-instance durability.
 */
export class IdempotencyStore implements IdempotencyStoreLike {
  private readonly entries = new Map<string, CachedResponse>();
  private readonly inFlight = new Map<string, string>();
  private readonly ttlMs: number;
  private readonly maxEntries = 5000;

  constructor(ttlSeconds = 3600) {
    this.ttlMs = ttlSeconds * 1000;
  }

  private buildKey(firebaseUid: string, toolName: string, idempotencyKey: string): string {
    return `${firebaseUid}\0${toolName}\0${idempotencyKey}`;
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    for (const [key, entry] of this.entries.entries()) {
      if (entry.expiresAt <= now) {
        this.entries.delete(key);
      }
    }
    while (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (!oldest) break;
      this.entries.delete(oldest);
    }
  }

  async executeOnce<T>(
    params: IdempotencyExecuteParams<T>,
  ): Promise<{ result: T; deduplicated: boolean }> {
    const now = Date.now();
    await this.purgeExpired(now);
    const key = this.buildKey(params.firebaseUid, params.toolName, params.idempotencyKey);
    const payloadHash = hashOperationPayload(params.payload);

    const existing = this.entries.get(key);
    if (existing && existing.expiresAt > now) {
      if (existing.payloadHash !== payloadHash) {
        throw new IdempotencyConflictError(params.idempotencyKey);
      }
      return { result: existing.result as T, deduplicated: true };
    }

    const activePayloadHash = this.inFlight.get(key);
    if (activePayloadHash !== undefined) {
      if (activePayloadHash !== payloadHash) {
        throw new IdempotencyConflictError(params.idempotencyKey);
      }
      throw new IdempotencyInProgressError(params.idempotencyKey);
    }

    this.inFlight.set(key, payloadHash);
    try {
      const result = await params.run();
      this.entries.set(key, {
        payloadHash,
        result,
        expiresAt: Date.now() + this.ttlMs,
      });
      return { result, deduplicated: false };
    } finally {
      this.inFlight.delete(key);
    }
  }
}
