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

/**
 * Duplicate-request protection scoped strictly to (firebaseUid, toolName, idempotencyKey).
 * Prevents retries from creating duplicate Firestore activities or daily plans.
 */
export class IdempotencyStore {
  private readonly entries = new Map<string, CachedResponse>();
  private readonly ttlMs: number;
  private readonly maxEntries = 5000;

  constructor(ttlSeconds = 3600) {
    this.ttlMs = ttlSeconds * 1000;
  }

  private buildKey(firebaseUid: string, toolName: string, idempotencyKey: string): string {
    return `${firebaseUid}::${toolName}::${idempotencyKey}`;
  }

  private purgeExpired(): void {
    const now = Date.now();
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

  async executeOnce<T>(params: {
    firebaseUid: string;
    toolName: string;
    idempotencyKey: string;
    payload: unknown;
    run: () => Promise<T>;
  }): Promise<{ result: T; deduplicated: boolean }> {
    this.purgeExpired();
    const key = this.buildKey(params.firebaseUid, params.toolName, params.idempotencyKey);
    const payloadHash = hashOperationPayload(params.payload);

    const existing = this.entries.get(key);
    if (existing && existing.expiresAt > Date.now()) {
      if (existing.payloadHash !== payloadHash) {
        throw new IdempotencyConflictError(params.idempotencyKey);
      }
      return { result: existing.result as T, deduplicated: true };
    }

    const result = await params.run();
    this.entries.set(key, {
      payloadHash,
      result,
      expiresAt: Date.now() + this.ttlMs,
    });
    return { result, deduplicated: false };
  }
}
