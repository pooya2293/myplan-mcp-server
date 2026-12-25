import crypto from 'node:crypto';
import type { Firestore } from 'firebase-admin/firestore';
import type { OAuthFirestoreLike } from '../auth/firestoreTokenStore.js';
import { sha256Hex, timingSafeEqualHex } from '../auth/tokenStore.js';
import {
  ConfirmationOwnershipError,
  ConfirmationStateError,
  buildConfirmationUrl,
  defaultDisplayDetails,
  effectiveStatus,
  generateConfirmationToken,
  generateReviewSessionToken,
  isValidConfirmationTokenFormat,
  isValidConfirmationTokenHash,
  type ConfirmationDecisionResult,
  type ConfirmationRecord,
  type ConfirmationReviewSession,
  type ConfirmationStatus,
  type ConfirmationStoreLike,
  type PendingConfirmationListItem,
  type PublicConfirmationSummary,
  type RequireConfirmationParams,
} from './confirmationStore.js';
import { ConfirmationRequiredError, hashOperationPayload } from './policy.js';

/**
 * Isolated, server-only top-level Firestore collections inside the existing
 * named MyPlan database (`ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307`).
 *
 * Security boundary:
 *   - Default-deny `firestore.rules` blocks all Android/web client access.
 *   - Never touches Android `users/{uid}` documents or business-data schemas.
 *   - Stores only SHA-256 hashes of confirmation tokens and approval session tokens.
 *   - All state transitions (approve, reject, consume, review-session consume) run
 *     inside atomic Firestore transactions.
 */
export const CONFIRMATION_COLLECTIONS = {
  confirmations: 'mcp_confirmations',
  reviewSessions: 'mcp_confirmation_auth_sessions',
} as const;

function stripUndefined<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    if (value !== undefined) out[key] = value;
  }
  return out;
}

export class FirestoreConfirmationStore implements ConfirmationStoreLike {
  private readonly db: OAuthFirestoreLike;

  constructor(
    firestore: Firestore | OAuthFirestoreLike,
    private readonly ttlSeconds = 300,
    private readonly publicBaseUrl?: string,
  ) {
    this.db = firestore as OAuthFirestoreLike;
  }

  private col(name: (typeof CONFIRMATION_COLLECTIONS)[keyof typeof CONFIRMATION_COLLECTIONS]) {
    return this.db.collection(name);
  }

  async requireOrConsume(params: RequireConfirmationParams): Promise<void> {
    const now = Date.now();
    const payloadHash = hashOperationPayload(params.canonicalPayload);

    if (params.confirmationId && isValidConfirmationTokenFormat(params.confirmationId)) {
      const hash = sha256Hex(params.confirmationId);
      const ref = this.col(CONFIRMATION_COLLECTIONS.confirmations).doc(hash);

      const consumed = await this.db.runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        if (!snap.exists) return false;
        const record = snap.data() as unknown as ConfirmationRecord | undefined;
        if (!record) return false;

        if (
          record.status === 'approved' &&
          record.expiresAt > now &&
          record.firebaseUid === params.firebaseUid &&
          record.toolName === params.toolName &&
          timingSafeEqualHex(record.payloadHash, payloadHash)
        ) {
          tx.update(ref, { status: 'consumed', consumedAt: now });
          return true;
        }

        if (record.firebaseUid === params.firebaseUid && record.status === 'pending' && record.expiresAt <= now) {
          tx.update(ref, { status: 'expired' });
        }
        return false;
      });

      if (consumed) return;
    }

    const rawToken = generateConfirmationToken();
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = now + this.ttlSeconds * 1000;
    const record: ConfirmationRecord = {
      tokenHash,
      firebaseUid: params.firebaseUid,
      toolName: params.toolName,
      payloadHash,
      summary: params.summary,
      details: params.details ?? defaultDisplayDetails(params.toolName, params.summary),
      status: 'pending',
      createdAt: now,
      expiresAt,
    };

    await this.col(CONFIRMATION_COLLECTIONS.confirmations)
      .doc(tokenHash)
      .set(stripUndefined({ ...record, details: stripUndefined({ ...record.details }) }));

    throw new ConfirmationRequiredError(
      rawToken,
      new Date(expiresAt).toISOString(),
      params.toolName,
      params.summary,
      buildConfirmationUrl(this.publicBaseUrl, rawToken),
    );
  }

  private async decideByHash(
    tokenHash: string,
    firebaseUid: string,
    decision: 'approved' | 'rejected',
  ): Promise<ConfirmationDecisionResult> {
    if (!isValidConfirmationTokenHash(tokenHash)) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }

    const ref = this.col(CONFIRMATION_COLLECTIONS.confirmations).doc(tokenHash);
    const now = Date.now();

    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) {
        throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
      }
      const record = snap.data() as unknown as ConfirmationRecord | undefined;
      if (!record) {
        throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
      }
      if (record.firebaseUid !== firebaseUid) {
        throw new ConfirmationOwnershipError();
      }

      const status = effectiveStatus(record, now);
      if (status === 'expired') {
        if (record.status === 'pending' || record.status === 'approved') {
          tx.update(ref, { status: 'expired' });
        }
        throw new ConfirmationStateError('expired', 'This confirmation request has expired.');
      }
      if (status !== 'pending') {
        throw new ConfirmationStateError(
          status,
          `This confirmation request has already been ${status}.`,
        );
      }

      tx.update(ref, {
        status: decision,
        decidedAt: now,
        decisionUid: firebaseUid,
      });

      return {
        approved: decision === 'approved',
        status: decision,
        toolName: record.toolName,
        summary: record.summary,
        details: { ...record.details, consequences: [...record.details.consequences] },
        expiresAt: new Date(record.expiresAt).toISOString(),
      };
    });
  }

  async approve(confirmationId: string, firebaseUid: string): Promise<ConfirmationDecisionResult> {
    if (!isValidConfirmationTokenFormat(confirmationId)) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }
    return this.decideByHash(sha256Hex(confirmationId), firebaseUid, 'approved');
  }

  async approveByHash(tokenHash: string, firebaseUid: string): Promise<ConfirmationDecisionResult> {
    return this.decideByHash(tokenHash, firebaseUid, 'approved');
  }

  async reject(confirmationId: string, firebaseUid: string): Promise<ConfirmationDecisionResult> {
    if (!isValidConfirmationTokenFormat(confirmationId)) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }
    return this.decideByHash(sha256Hex(confirmationId), firebaseUid, 'rejected');
  }

  async rejectByHash(tokenHash: string, firebaseUid: string): Promise<ConfirmationDecisionResult> {
    return this.decideByHash(tokenHash, firebaseUid, 'rejected');
  }

  async getStatusByToken(rawToken: string): Promise<{
    exists: boolean;
    status: ConfirmationStatus | 'not_found';
    tokenHash?: string;
  }> {
    if (!isValidConfirmationTokenFormat(rawToken)) {
      return { exists: false, status: 'not_found' };
    }
    const tokenHash = sha256Hex(rawToken);
    const snap = await this.col(CONFIRMATION_COLLECTIONS.confirmations).doc(tokenHash).get();
    if (!snap.exists) {
      return { exists: false, status: 'not_found' };
    }
    const record = snap.data() as unknown as ConfirmationRecord | undefined;
    if (!record) {
      return { exists: false, status: 'not_found' };
    }
    return {
      exists: true,
      status: effectiveStatus(record),
      tokenHash,
    };
  }

  async getForOwnerByHash(
    tokenHash: string,
    firebaseUid: string,
  ): Promise<PublicConfirmationSummary> {
    if (!isValidConfirmationTokenHash(tokenHash)) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }
    const snap = await this.col(CONFIRMATION_COLLECTIONS.confirmations).doc(tokenHash).get();
    if (!snap.exists) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }
    const record = snap.data() as unknown as ConfirmationRecord | undefined;
    if (!record) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }
    if (record.firebaseUid !== firebaseUid) {
      throw new ConfirmationOwnershipError();
    }
    return {
      toolName: record.toolName,
      summary: record.summary,
      details: { ...record.details, consequences: [...record.details.consequences] },
      status: effectiveStatus(record),
      expiresAt: new Date(record.expiresAt).toISOString(),
    };
  }

  async createReviewSession(params: {
    firebaseUid: string;
    tokenHash: string;
    ttlSeconds?: number;
  }): Promise<{ rawSessionToken: string; csrfToken: string; expiresAt: number }> {
    const now = Date.now();
    const rawSessionToken = generateReviewSessionToken();
    const sessionHash = sha256Hex(rawSessionToken);
    const csrfToken = crypto.randomBytes(24).toString('base64url');
    const expiresAt = now + (params.ttlSeconds ?? this.ttlSeconds) * 1000;

    const record: ConfirmationReviewSession = {
      sessionHash,
      csrfToken,
      firebaseUid: params.firebaseUid,
      tokenHash: params.tokenHash,
      createdAt: now,
      expiresAt,
    };
    await this.col(CONFIRMATION_COLLECTIONS.reviewSessions).doc(sessionHash).set({ ...record });
    return { rawSessionToken, csrfToken, expiresAt };
  }

  async getReviewSession(rawSessionToken: string): Promise<ConfirmationReviewSession | null> {
    if (!rawSessionToken) return null;
    const hash = sha256Hex(rawSessionToken);
    const ref = this.col(CONFIRMATION_COLLECTIONS.reviewSessions).doc(hash);
    const snap = await ref.get();
    if (!snap.exists) return null;
    const session = snap.data() as unknown as ConfirmationReviewSession | undefined;
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      await ref.delete();
      return null;
    }
    return { ...session };
  }

  async consumeReviewSession(
    rawSessionToken: string,
    csrfToken: string,
  ): Promise<ConfirmationReviewSession | null> {
    if (!rawSessionToken || !csrfToken) return null;
    const hash = sha256Hex(rawSessionToken);
    const ref = this.col(CONFIRMATION_COLLECTIONS.reviewSessions).doc(hash);
    const now = Date.now();

    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return null;
      const session = snap.data() as unknown as ConfirmationReviewSession | undefined;
      if (!session) return null;
      if (session.expiresAt <= now) {
        tx.delete(ref);
        return null;
      }
      if (!timingSafeEqualHex(sha256Hex(session.csrfToken), sha256Hex(csrfToken))) {
        return null;
      }
      tx.delete(ref);
      return { ...session };
    });
  }

  async deleteReviewSession(rawSessionToken: string): Promise<void> {
    if (!rawSessionToken) return;
    await this.col(CONFIRMATION_COLLECTIONS.reviewSessions)
      .doc(sha256Hex(rawSessionToken))
      .delete();
  }

  async getPendingForUser(firebaseUid: string): Promise<PendingConfirmationListItem[]> {
    const now = Date.now();
    const snap = await this.col(CONFIRMATION_COLLECTIONS.confirmations)
      .where('firebaseUid', '==', firebaseUid)
      .get();

    const results: PendingConfirmationListItem[] = [];
    for (const doc of snap.docs) {
      const record = doc.data() as unknown as ConfirmationRecord | undefined;
      if (!record || record.firebaseUid !== firebaseUid) continue;
      const status = effectiveStatus(record, now);
      if (status === 'pending' || status === 'approved') {
        results.push({
          confirmationId: record.tokenHash,
          tokenHash: record.tokenHash,
          toolName: record.toolName,
          summary: record.summary,
          details: { ...record.details, consequences: [...record.details.consequences] },
          status,
          expiresAt: new Date(record.expiresAt).toISOString(),
          approved: status === 'approved',
        });
      }
    }
    return results;
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    for (const colName of [
      CONFIRMATION_COLLECTIONS.confirmations,
      CONFIRMATION_COLLECTIONS.reviewSessions,
    ] as const) {
      const snap = await this.col(colName).where('expiresAt', '<=', now).get();
      for (const doc of snap.docs) {
        await this.col(colName).doc(doc.id).delete();
      }
    }
  }
}
