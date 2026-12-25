import crypto from 'node:crypto';
import { sha256Hex, timingSafeEqualHex } from '../auth/tokenStore.js';
import { ConfirmationRequiredError, hashOperationPayload } from './policy.js';

export type ConfirmationStatus = 'pending' | 'approved' | 'rejected' | 'consumed' | 'expired';

export interface ConfirmationDisplayDetails {
  operationTitle: string;
  actionType: 'delete_activity' | 'create_daily_plan';
  targetLabel: string;
  targetDate?: string;
  targetId?: string;
  affectedCount?: number;
  newActivityCount?: number;
  consequences: string[];
}

export interface ConfirmationRecord {
  tokenHash: string;
  firebaseUid: string;
  toolName: string;
  payloadHash: string;
  summary: string;
  details: ConfirmationDisplayDetails;
  status: ConfirmationStatus;
  createdAt: number;
  expiresAt: number;
  decidedAt?: number;
  consumedAt?: number;
  decisionUid?: string;
}

export interface PublicConfirmationSummary {
  toolName: string;
  summary: string;
  details: ConfirmationDisplayDetails;
  status: ConfirmationStatus;
  expiresAt: string;
}

export interface ConfirmationDecisionResult {
  approved: boolean;
  status: ConfirmationStatus;
  toolName: string;
  summary: string;
  details: ConfirmationDisplayDetails;
  expiresAt: string;
}

export interface ConfirmationReviewSession {
  sessionHash: string;
  csrfToken: string;
  firebaseUid: string;
  tokenHash: string;
  createdAt: number;
  expiresAt: number;
}

export interface RequireConfirmationParams {
  firebaseUid: string;
  toolName: string;
  canonicalPayload: unknown;
  confirmationId?: string;
  summary: string;
  details?: ConfirmationDisplayDetails;
}

export interface PendingConfirmationListItem {
  /**
   * SHA-256 hex tokenHash of the pending confirmation (preserved for backward
   * compatibility with clients reading `confirmationId` from GET /confirmations/pending).
   * Raw `cfm_...` execution tokens are never stored or returned here.
   */
  confirmationId: string;
  /** Explicit SHA-256 hex identifier matching approveByHash()/rejectByHash() and POST /confirmations/{approve,reject}. */
  tokenHash: string;
  toolName: string;
  summary: string;
  details: ConfirmationDisplayDetails;
  status: ConfirmationStatus;
  expiresAt: string;
  approved: boolean;
}

export class ConfirmationOwnershipError extends Error {
  public readonly code = 'CONFIRMATION_OWNERSHIP_DENIED';
  constructor(message = 'This confirmation belongs to a different MyPlan account.') {
    super(message);
    this.name = 'ConfirmationOwnershipError';
  }
}

export class ConfirmationStateError extends Error {
  public readonly code = 'CONFIRMATION_INVALID_STATE';
  constructor(
    public readonly status: ConfirmationStatus | 'not_found',
    message: string,
  ) {
    super(message);
    this.name = 'ConfirmationStateError';
  }
}

export const CONFIRMATION_TOKEN_PATTERN = /^cfm_[A-Za-z0-9_-]{32,128}$/;
export const CONFIRMATION_TOKEN_HASH_PATTERN = /^[a-f0-9]{64}$/;

export function isValidConfirmationTokenFormat(token: string): boolean {
  return CONFIRMATION_TOKEN_PATTERN.test(token);
}

export function isValidConfirmationTokenHash(hash: string): boolean {
  return CONFIRMATION_TOKEN_HASH_PATTERN.test(hash);
}

export function generateConfirmationToken(): string {
  return `cfm_${crypto.randomBytes(32).toString('base64url')}`;
}

export function generateReviewSessionToken(): string {
  return `cms_${crypto.randomBytes(32).toString('base64url')}`;
}

export function buildConfirmationUrl(publicBaseUrl: string | undefined, rawToken: string): string | undefined {
  if (!publicBaseUrl) return undefined;
  const cleanBase = publicBaseUrl.replace(/\/+$/, '');
  return `${cleanBase}/confirmations/review?token=${encodeURIComponent(rawToken)}`;
}

export function defaultDisplayDetails(
  toolName: string,
  summary: string,
): ConfirmationDisplayDetails {
  const isDelete = toolName === 'delete_activity';
  return {
    operationTitle: isDelete ? 'Permanently Delete Activity' : 'Replace Daily Plan',
    actionType: isDelete ? 'delete_activity' : 'create_daily_plan',
    targetLabel: summary,
    consequences: [
      isDelete
        ? 'The selected activity and linked schedule records will be permanently deleted.'
        : 'Existing scheduled activities for the selected date will be permanently replaced.',
      'This action cannot be undone.',
    ],
  };
}

export function effectiveStatus(record: ConfirmationRecord, now = Date.now()): ConfirmationStatus {
  if (record.status === 'pending' && record.expiresAt <= now) {
    return 'expired';
  }
  if (record.status === 'approved' && record.expiresAt <= now) {
    return 'expired';
  }
  return record.status;
}

export interface ConfirmationStoreLike {
  requireOrConsume(params: RequireConfirmationParams): Promise<void>;
  /** Approves a pending confirmation using its raw `cfm_...` execution token only. */
  approve(confirmationId: string, firebaseUid: string): Promise<ConfirmationDecisionResult>;
  /** Approves a pending confirmation using its 64-char lowercase hex SHA-256 `tokenHash` only. */
  approveByHash(tokenHash: string, firebaseUid: string): Promise<ConfirmationDecisionResult>;
  /** Rejects a pending confirmation using its raw `cfm_...` execution token only. */
  reject(confirmationId: string, firebaseUid: string): Promise<ConfirmationDecisionResult>;
  /** Rejects a pending confirmation using its 64-char lowercase hex SHA-256 `tokenHash` only. */
  rejectByHash(tokenHash: string, firebaseUid: string): Promise<ConfirmationDecisionResult>;
  getStatusByToken(rawToken: string): Promise<{ exists: boolean; status: ConfirmationStatus | 'not_found'; tokenHash?: string }>;
  getForOwnerByHash(tokenHash: string, firebaseUid: string): Promise<PublicConfirmationSummary>;
  createReviewSession(params: {
    firebaseUid: string;
    tokenHash: string;
    ttlSeconds?: number;
  }): Promise<{ rawSessionToken: string; csrfToken: string; expiresAt: number }>;
  getReviewSession(rawSessionToken: string): Promise<ConfirmationReviewSession | null>;
  consumeReviewSession(rawSessionToken: string, csrfToken: string): Promise<ConfirmationReviewSession | null>;
  deleteReviewSession(rawSessionToken: string): Promise<void>;
  getPendingForUser(firebaseUid: string): Promise<PendingConfirmationListItem[]>;
  purgeExpired(now?: number): Promise<void>;
}

/**
 * In-memory implementation of ConfirmationStoreLike for local development
 * (when FIREBASE_PROJECT_ID is unset) and automated unit tests.
 * Uses the exact same hashed-token storage, single-use transitions, and
 * ownership checks as FirestoreConfirmationStore.
 */
export class ConfirmationStore implements ConfirmationStoreLike {
  private readonly records = new Map<string, ConfirmationRecord>();
  private readonly reviewSessions = new Map<string, ConfirmationReviewSession>();
  private readonly maxEntries = 2000;

  constructor(
    private readonly ttlSeconds = 300,
    private readonly publicBaseUrl?: string,
  ) {}

  private evictIfNeeded(): void {
    const now = Date.now();
    for (const [hash, record] of this.records.entries()) {
      if (record.expiresAt <= now && (record.status === 'consumed' || record.status === 'rejected' || record.status === 'expired')) {
        this.records.delete(hash);
      }
    }
    while (this.records.size >= this.maxEntries) {
      const oldestKey = this.records.keys().next().value;
      if (!oldestKey) break;
      this.records.delete(oldestKey);
    }
  }

  async requireOrConsume(params: RequireConfirmationParams): Promise<void> {
    this.evictIfNeeded();
    const now = Date.now();
    const payloadHash = hashOperationPayload(params.canonicalPayload);

    if (params.confirmationId && isValidConfirmationTokenFormat(params.confirmationId)) {
      const hash = sha256Hex(params.confirmationId);
      const record = this.records.get(hash);
      if (
        record &&
        record.status === 'approved' &&
        record.expiresAt > now &&
        record.firebaseUid === params.firebaseUid &&
        record.toolName === params.toolName &&
        timingSafeEqualHex(record.payloadHash, payloadHash)
      ) {
        record.status = 'consumed';
        record.consumedAt = now;
        return;
      }
    }

    const rawToken = generateConfirmationToken();
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = now + this.ttlSeconds * 1000;
    this.records.set(tokenHash, {
      tokenHash,
      firebaseUid: params.firebaseUid,
      toolName: params.toolName,
      payloadHash,
      summary: params.summary,
      details: params.details ?? defaultDisplayDetails(params.toolName, params.summary),
      status: 'pending',
      createdAt: now,
      expiresAt,
    });

    throw new ConfirmationRequiredError(
      rawToken,
      new Date(expiresAt).toISOString(),
      params.toolName,
      params.summary,
      buildConfirmationUrl(this.publicBaseUrl, rawToken),
    );
  }

  private decideByHash(
    tokenHash: string,
    firebaseUid: string,
    decision: 'approved' | 'rejected',
  ): ConfirmationDecisionResult {
    if (!isValidConfirmationTokenHash(tokenHash)) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }
    const now = Date.now();
    const record = this.records.get(tokenHash);
    if (!record) {
      throw new ConfirmationStateError('not_found', 'Confirmation request not found.');
    }
    if (record.firebaseUid !== firebaseUid) {
      throw new ConfirmationOwnershipError();
    }
    const status = effectiveStatus(record, now);
    if (status === 'expired') {
      record.status = 'expired';
      throw new ConfirmationStateError('expired', 'This confirmation request has expired.');
    }
    if (status !== 'pending') {
      throw new ConfirmationStateError(
        status,
        `This confirmation request has already been ${status}.`,
      );
    }

    record.status = decision;
    record.decidedAt = now;
    record.decisionUid = firebaseUid;
    return {
      approved: decision === 'approved',
      status: decision,
      toolName: record.toolName,
      summary: record.summary,
      details: record.details,
      expiresAt: new Date(record.expiresAt).toISOString(),
    };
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
    const record = this.records.get(tokenHash);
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
    const record = this.records.get(tokenHash);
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
    this.reviewSessions.set(sessionHash, {
      sessionHash,
      csrfToken,
      firebaseUid: params.firebaseUid,
      tokenHash: params.tokenHash,
      createdAt: now,
      expiresAt,
    });
    return { rawSessionToken, csrfToken, expiresAt };
  }

  async getReviewSession(rawSessionToken: string): Promise<ConfirmationReviewSession | null> {
    if (!rawSessionToken) return null;
    const hash = sha256Hex(rawSessionToken);
    const session = this.reviewSessions.get(hash);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      this.reviewSessions.delete(hash);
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
    const session = this.reviewSessions.get(hash);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      this.reviewSessions.delete(hash);
      return null;
    }
    if (!timingSafeEqualHex(sha256Hex(session.csrfToken), sha256Hex(csrfToken))) {
      return null;
    }
    this.reviewSessions.delete(hash);
    return { ...session };
  }

  async deleteReviewSession(rawSessionToken: string): Promise<void> {
    if (!rawSessionToken) return;
    this.reviewSessions.delete(sha256Hex(rawSessionToken));
  }

  async getPendingForUser(firebaseUid: string): Promise<PendingConfirmationListItem[]> {
    const now = Date.now();
    const results: PendingConfirmationListItem[] = [];
    for (const record of this.records.values()) {
      if (record.firebaseUid === firebaseUid) {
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
    }
    return results;
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    for (const [hash, record] of this.records.entries()) {
      if (record.expiresAt <= now) {
        this.records.delete(hash);
      }
    }
    for (const [hash, session] of this.reviewSessions.entries()) {
      if (session.expiresAt <= now) {
        this.reviewSessions.delete(hash);
      }
    }
  }
}
