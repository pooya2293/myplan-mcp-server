import crypto from 'node:crypto';
import { ConfirmationRequiredError, hashOperationPayload } from './policy.js';

interface ConfirmationRecord {
  id: string;
  firebaseUid: string;
  toolName: string;
  payloadHash: string;
  summary: string;
  expiresAt: number;
  approved: boolean;
  consumed: boolean;
}

/**
 * Server-side confirmation store for HIGH_IMPACT / destructive operations.
 *
 * ChatGPT CANNOT approve its own confirmation request. A challenge is created
 * unapproved (`approved: false`), and only becomes executable after the
 * authenticated user explicitly approves that exact confirmation ID via the
 * server's user-facing approval endpoint or verified confirmation flow.
 */
export class ConfirmationStore {
  private readonly records = new Map<string, ConfirmationRecord>();
  private readonly maxEntries = 2000;

  constructor(private readonly ttlSeconds = 300) {}

  private purgeExpired(): void {
    const now = Date.now();
    for (const [id, record] of this.records.entries()) {
      if (record.expiresAt <= now || record.consumed) {
        this.records.delete(id);
      }
    }
    while (this.records.size >= this.maxEntries) {
      const oldestKey = this.records.keys().next().value;
      if (!oldestKey) break;
      this.records.delete(oldestKey);
    }
  }

  /**
   * Verifies that an approved, unexpired, unused confirmation token exists for
   * the exact (firebaseUid, toolName, payloadHash) tuple. If missing or invalid,
   * creates a new unapproved challenge and throws ConfirmationRequiredError.
   */
  requireOrConsume(params: {
    firebaseUid: string;
    toolName: string;
    canonicalPayload: unknown;
    confirmationId?: string;
    summary: string;
  }): void {
    this.purgeExpired();
    const payloadHash = hashOperationPayload(params.canonicalPayload);

    if (params.confirmationId) {
      const record = this.records.get(params.confirmationId);
      if (
        record &&
        record.approved &&
        !record.consumed &&
        record.expiresAt > Date.now() &&
        record.firebaseUid === params.firebaseUid &&
        record.toolName === params.toolName &&
        record.payloadHash === payloadHash
      ) {
        record.consumed = true;
        this.records.delete(record.id);
        return;
      }
    }

    const id = `cfm_${crypto.randomBytes(16).toString('base64url')}`;
    const expiresAt = Date.now() + this.ttlSeconds * 1000;
    this.records.set(id, {
      id,
      firebaseUid: params.firebaseUid,
      toolName: params.toolName,
      payloadHash,
      summary: params.summary,
      expiresAt,
      approved: false,
      consumed: false,
    });

    throw new ConfirmationRequiredError(
      id,
      new Date(expiresAt).toISOString(),
      params.toolName,
      params.summary,
    );
  }

  /**
   * Marks a pending challenge as approved strictly for the owning Firebase UID.
   */
  approve(confirmationId: string, firebaseUid: string): {
    approved: boolean;
    toolName: string;
    summary: string;
    expiresAt: string;
  } {
    this.purgeExpired();
    const record = this.records.get(confirmationId);
    if (!record || record.consumed || record.expiresAt <= Date.now()) {
      throw new Error('Confirmation challenge not found or expired.');
    }
    if (record.firebaseUid !== firebaseUid) {
      throw new Error('Confirmation challenge belongs to a different user.');
    }
    record.approved = true;
    return {
      approved: true,
      toolName: record.toolName,
      summary: record.summary,
      expiresAt: new Date(record.expiresAt).toISOString(),
    };
  }

  getPendingForUser(firebaseUid: string): Array<{
    confirmationId: string;
    toolName: string;
    summary: string;
    expiresAt: string;
    approved: boolean;
  }> {
    this.purgeExpired();
    const results: Array<{
      confirmationId: string;
      toolName: string;
      summary: string;
      expiresAt: string;
      approved: boolean;
    }> = [];
    for (const record of this.records.values()) {
      if (record.firebaseUid === firebaseUid && !record.consumed && record.expiresAt > Date.now()) {
        results.push({
          confirmationId: record.id,
          toolName: record.toolName,
          summary: record.summary,
          expiresAt: new Date(record.expiresAt).toISOString(),
          approved: record.approved,
        });
      }
    }
    return results;
  }
}
