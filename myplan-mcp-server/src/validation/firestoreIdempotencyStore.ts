import crypto from 'node:crypto';
import type { Firestore } from 'firebase-admin/firestore';
import type { OAuthFirestoreLike } from '../auth/firestoreTokenStore.js';
import { sha256Hex, timingSafeEqualHex } from '../auth/tokenStore.js';
import { hashOperationPayload } from '../permissions/policy.js';
import {
  IdempotencyConflictError,
  IdempotencyInProgressError,
  type IdempotencyExecuteParams,
  type IdempotencyStoreLike,
} from './idempotency.js';

export const IDEMPOTENCY_COLLECTION = 'mcp_idempotency_keys';
const DEFAULT_LEASE_MS = 60_000;

type IdempotencyStatus = 'in_progress' | 'completed';

interface IdempotencyDoc {
  keyHash: string;
  firebaseUid: string;
  toolName: string;
  payloadHash: string;
  status: IdempotencyStatus;
  leaseId?: string;
  result?: unknown;
  createdAt: number;
  updatedAt: number;
  expiresAt: number;
}

/**
 * Durable, multi-instance idempotency store backed by an isolated, server-only
 * top-level collection (`mcp_idempotency_keys`) inside the existing named MyPlan
 * Firestore database.
 *
 * Guarantees:
 *   - Document ID is SHA-256 of `(firebaseUid, toolName, idempotencyKey)` so keys
 *     are strictly isolated per user and tool and never expose raw key values.
 *   - Atomic Firestore transaction acquires an `in_progress` lease before running
 *     the side effect, preventing duplicate execution across concurrent requests
 *     and multiple Cloud Run instances.
 *   - Replaying the same key with a different payload throws `IdempotencyConflictError`.
 *   - Concurrent requests matching an active `in_progress` lease throw
 *     `IdempotencyInProgressError` without re-running the operation.
 *   - Failed operations release only their own lease so legitimate retries can proceed.
 *   - Completed results are stored until `expiresAt` (configured by IDEMPOTENCY_TTL_SECONDS).
 */
export class FirestoreIdempotencyStore implements IdempotencyStoreLike {
  private readonly db: OAuthFirestoreLike;
  private readonly ttlMs: number;
  private readonly leaseMs: number;

  constructor(
    firestore: Firestore | OAuthFirestoreLike,
    ttlSeconds = 3600,
    leaseMs = DEFAULT_LEASE_MS,
  ) {
    this.db = firestore as OAuthFirestoreLike;
    this.ttlMs = ttlSeconds * 1000;
    this.leaseMs = leaseMs;
  }

  private buildKeyHash(firebaseUid: string, toolName: string, idempotencyKey: string): string {
    return sha256Hex(`${firebaseUid}\0${toolName}\0${idempotencyKey}`);
  }

  private async releaseLeaseIfOwned(keyHash: string, leaseId: string): Promise<void> {
    const ref = this.db.collection(IDEMPOTENCY_COLLECTION).doc(keyHash);
    await this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return;
      const existing = snap.data() as unknown as IdempotencyDoc | undefined;
      if (existing && existing.status === 'in_progress' && existing.leaseId === leaseId) {
        tx.delete(ref);
      }
    });
  }

  async executeOnce<T>(
    params: IdempotencyExecuteParams<T>,
  ): Promise<{ result: T; deduplicated: boolean }> {
    const now = Date.now();
    const keyHash = this.buildKeyHash(params.firebaseUid, params.toolName, params.idempotencyKey);
    const payloadHash = hashOperationPayload(params.payload);
    const leaseId = crypto.randomBytes(16).toString('hex');
    const ref = this.db.collection(IDEMPOTENCY_COLLECTION).doc(keyHash);

    const claim = await this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const existing = snap.exists
        ? (snap.data() as unknown as IdempotencyDoc | undefined)
        : undefined;

      if (existing && existing.expiresAt > now) {
        if (existing.firebaseUid !== params.firebaseUid || existing.toolName !== params.toolName) {
          return { kind: 'conflict' as const };
        }
        if (!timingSafeEqualHex(existing.payloadHash, payloadHash)) {
          return { kind: 'conflict' as const };
        }
        if (existing.status === 'completed') {
          return { kind: 'cached' as const, result: existing.result as T };
        }
        return { kind: 'in_progress' as const };
      }

      const record: IdempotencyDoc = {
        keyHash,
        firebaseUid: params.firebaseUid,
        toolName: params.toolName,
        payloadHash,
        status: 'in_progress',
        leaseId,
        createdAt: now,
        updatedAt: now,
        expiresAt: now + this.leaseMs,
      };
      tx.set(ref, { ...record });
      return { kind: 'acquired' as const };
    });

    if (claim.kind === 'conflict') {
      throw new IdempotencyConflictError(params.idempotencyKey);
    }
    if (claim.kind === 'in_progress') {
      throw new IdempotencyInProgressError(params.idempotencyKey);
    }
    if (claim.kind === 'cached') {
      return { result: claim.result, deduplicated: true };
    }

    let result: T;
    try {
      result = await params.run();
    } catch (err) {
      await this.releaseLeaseIfOwned(keyHash, leaseId).catch(() => {
        // Ignore cleanup failure so the original tool error propagates cleanly.
      });
      throw err;
    }

    const completedAt = Date.now();
    await this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const existing = snap.exists
        ? (snap.data() as unknown as IdempotencyDoc | undefined)
        : undefined;
      if (existing && existing.status === 'in_progress' && existing.leaseId !== leaseId) {
        return;
      }
      const completed: IdempotencyDoc = {
        keyHash,
        firebaseUid: params.firebaseUid,
        toolName: params.toolName,
        payloadHash,
        status: 'completed',
        result,
        createdAt: existing?.createdAt ?? now,
        updatedAt: completedAt,
        expiresAt: completedAt + this.ttlMs,
      };
      tx.set(ref, { ...completed });
    });

    return { result, deduplicated: false };
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    const snap = await this.db
      .collection(IDEMPOTENCY_COLLECTION)
      .where('expiresAt', '<=', now)
      .get();
    for (const doc of snap.docs) {
      await this.db.collection(IDEMPOTENCY_COLLECTION).doc(doc.id).delete();
    }
  }
}
