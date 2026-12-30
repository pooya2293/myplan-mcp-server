import { type Firestore } from 'firebase-admin/firestore';
import {
  sha256Hex,
  timingSafeEqualHex,
  tokenResourceMismatch,
  type OAuthStore,
  type RotateRefreshTokenAtomicInput,
  type RotateRefreshTokenAtomicResult,
} from './tokenStore.js';
import type {
  AccessTokenRecord,
  AccountLinkRecord,
  AuthorizationCodeRecord,
  PendingLoginSession,
  RefreshTokenRecord,
  RegisteredClient,
} from './types.js';

/**
 * Isolated, server-only top-level Firestore collections inside the existing
 * named MyPlan database (`ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307`).
 *
 * Security boundary:
 *   - Default-deny `firestore.rules` (`match /{document=**} { allow read, write: if false; }`)
 *     blocks ALL Android/web clients from reading or modifying these collections.
 *   - Firebase Admin SDK operates server-side only and never touches any existing
 *     Android `users/{uid}` collection or document.
 *   - Only SHA-256 hashes of secrets, codes, nonces, and tokens are stored at rest.
 *     Short-lived (30s) idempotent refresh replacement pairs are stored only as
 *     AES-256-GCM ciphertext bound with AAD and cleared on rotation, revocation, or expiry.
 */
export const OAUTH_COLLECTIONS = {
  clients: 'mcp_oauth_clients',
  pendingLogins: 'mcp_oauth_pending_logins',
  authCodes: 'mcp_oauth_auth_codes',
  accountLinks: 'mcp_oauth_account_links',
  accessTokens: 'mcp_oauth_access_tokens',
  refreshTokens: 'mcp_oauth_refresh_tokens',
} as const;

export interface OAuthDocSnapshotLike {
  id: string;
  exists: boolean;
  data(): Record<string, unknown> | undefined;
}

export interface OAuthDocRefLike {
  id: string;
  get(): Promise<OAuthDocSnapshotLike>;
  set(data: Record<string, unknown>): Promise<unknown>;
  update(data: Record<string, unknown>): Promise<unknown>;
  delete(): Promise<unknown>;
}

export interface OAuthQuerySnapshotLike {
  docs: OAuthDocSnapshotLike[];
}

export interface OAuthQueryLike {
  where(field: string, op: '==' | '<=', value: unknown): OAuthQueryLike;
  get(): Promise<OAuthQuerySnapshotLike>;
}

export interface OAuthCollectionLike extends OAuthQueryLike {
  doc(id: string): OAuthDocRefLike;
}

export interface OAuthTransactionLike {
  get(ref: OAuthDocRefLike): Promise<OAuthDocSnapshotLike>;
  set(ref: OAuthDocRefLike, data: Record<string, unknown>): void;
  update(ref: OAuthDocRefLike, data: Record<string, unknown>): void;
  delete(ref: OAuthDocRefLike): void;
}

export interface OAuthFirestoreLike {
  collection(name: string): OAuthCollectionLike;
  runTransaction<T>(fn: (tx: OAuthTransactionLike) => Promise<T>): Promise<T>;
}

function stripUndefined<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    if (value !== undefined) out[key] = value;
  }
  return out;
}

/**
 * Durable Firestore-backed OAuth 2.1 store persisting clients, pending Google
 * Sign-In sessions, single-use auth codes, hashed access/refresh tokens,
 * refresh-token family rotation/revocation state, and Firebase UID account links.
 */
export class FirestoreOAuthStore implements OAuthStore {
  private readonly db: OAuthFirestoreLike;

  constructor(firestore: Firestore | OAuthFirestoreLike) {
    this.db = firestore as OAuthFirestoreLike;
  }

  private col(name: (typeof OAUTH_COLLECTIONS)[keyof typeof OAUTH_COLLECTIONS]) {
    return this.db.collection(name);
  }

  async registerClient(client: RegisteredClient): Promise<void> {
    await this.col(OAUTH_COLLECTIONS.clients)
      .doc(client.clientId)
      .set(stripUndefined({ ...client, redirectUris: [...client.redirectUris] }));
  }

  async getClient(clientId: string): Promise<RegisteredClient | undefined> {
    if (!clientId) return undefined;
    const snap = await this.col(OAUTH_COLLECTIONS.clients).doc(clientId).get();
    if (!snap.exists) return undefined;
    const data = snap.data() as unknown as RegisteredClient | undefined;
    return data ? { ...data, redirectUris: [...data.redirectUris] } : undefined;
  }

  async countClients(): Promise<number> {
    const snap = await this.col(OAUTH_COLLECTIONS.clients).get();
    return snap.docs.length;
  }

  async savePendingLogin(session: PendingLoginSession): Promise<void> {
    const id = sha256Hex(session.googleState);
    await this.col(OAUTH_COLLECTIONS.pendingLogins)
      .doc(id)
      .set(stripUndefined({ ...session, scopes: [...session.scopes] }));
  }

  async peekPendingLogin(
    googleState: string,
    cookieNonce: string,
  ): Promise<PendingLoginSession | null> {
    const ref = this.col(OAUTH_COLLECTIONS.pendingLogins).doc(sha256Hex(googleState));
    const snap = await ref.get();
    if (!snap.exists) return null;
    const entry = snap.data() as unknown as PendingLoginSession;
    if (entry.expiresAt <= Date.now()) {
      await ref.delete();
      return null;
    }
    if (!timingSafeEqualHex(entry.nonceHash, sha256Hex(cookieNonce))) return null;
    return { ...entry, scopes: [...entry.scopes] };
  }

  async consumePendingLogin(
    googleState: string,
    cookieNonce: string,
  ): Promise<PendingLoginSession | null> {
    const ref = this.col(OAUTH_COLLECTIONS.pendingLogins).doc(sha256Hex(googleState));
    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return null;
      const entry = snap.data() as unknown as PendingLoginSession;
      tx.delete(ref); // single-use regardless of outcome
      if (entry.expiresAt <= Date.now()) return null;
      if (!timingSafeEqualHex(entry.nonceHash, sha256Hex(cookieNonce))) return null;
      return { ...entry, scopes: [...entry.scopes] };
    });
  }

  async saveAuthCode(record: AuthorizationCodeRecord): Promise<void> {
    await this.col(OAUTH_COLLECTIONS.authCodes)
      .doc(record.codeHash)
      .set(stripUndefined({ ...record, scopes: [...record.scopes] }));
  }

  async consumeAuthCode(rawCode: string): Promise<AuthorizationCodeRecord | null> {
    const ref = this.col(OAUTH_COLLECTIONS.authCodes).doc(sha256Hex(rawCode));
    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return null;
      const record = snap.data() as unknown as AuthorizationCodeRecord;
      tx.delete(ref); // single-use
      if (record.used || record.expiresAt <= Date.now()) {
        return null;
      }
      return { ...record, used: true, scopes: [...record.scopes] };
    });
  }

  async saveAccountLink(record: AccountLinkRecord): Promise<void> {
    await this.col(OAUTH_COLLECTIONS.accountLinks)
      .doc(record.linkId)
      .set(stripUndefined({ ...record, scopes: [...record.scopes] }));
  }

  async getAccountLink(linkId: string): Promise<AccountLinkRecord | null> {
    if (!linkId) return null;
    const snap = await this.col(OAUTH_COLLECTIONS.accountLinks).doc(linkId).get();
    if (!snap.exists) return null;
    const record = snap.data() as unknown as AccountLinkRecord | undefined;
    return record ? { ...record, scopes: [...record.scopes] } : null;
  }

  async revokeAccountLink(linkId: string, reason = 'revoked'): Promise<boolean> {
    const ref = this.col(OAUTH_COLLECTIONS.accountLinks).doc(linkId);
    const snap = await ref.get();
    if (!snap.exists) return false;
    const record = snap.data() as unknown as AccountLinkRecord;
    if (!record.revoked) {
      const now = Date.now();
      await ref.update({
        revoked: true,
        revokedAt: now,
        revokedReason: reason,
        updatedAt: now,
      });
    }
    await this.revokeFamily(record.familyId, reason);
    return true;
  }

  async saveAccessToken(record: AccessTokenRecord): Promise<void> {
    await this.col(OAUTH_COLLECTIONS.accessTokens)
      .doc(record.tokenHash)
      .set(stripUndefined({ ...record, scopes: [...record.scopes] }));
  }

  async getAccessToken(rawToken: string): Promise<AccessTokenRecord | null> {
    const snap = await this.col(OAUTH_COLLECTIONS.accessTokens).doc(sha256Hex(rawToken)).get();
    if (!snap.exists) return null;
    const record = snap.data() as unknown as AccessTokenRecord;
    if (record.revoked || record.expiresAt <= Date.now()) {
      return null;
    }
    return { ...record, scopes: [...record.scopes] };
  }

  async saveRefreshToken(record: RefreshTokenRecord): Promise<void> {
    await this.col(OAUTH_COLLECTIONS.refreshTokens)
      .doc(record.tokenHash)
      .set(stripUndefined({ ...record, scopes: [...record.scopes] }));
  }

  async getRefreshToken(rawToken: string): Promise<RefreshTokenRecord | null> {
    const snap = await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(sha256Hex(rawToken)).get();
    if (!snap.exists) return null;
    const record = snap.data() as unknown as RefreshTokenRecord | undefined;
    return record ? { ...record, scopes: [...record.scopes] } : null;
  }

  async markRefreshTokenRotated(tokenHash: string): Promise<void> {
    await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(tokenHash).update({ rotated: true });
  }

  async markRefreshTokenRevoked(tokenHash: string): Promise<void> {
    await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(tokenHash).update({
      revoked: true,
      encryptedReplacement: null,
      replacementExpiresAt: null,
    });
  }

  async rotateRefreshTokenAtomic(
    input: RotateRefreshTokenAtomicInput,
  ): Promise<RotateRefreshTokenAtomicResult> {
    const refreshRef = this.col(OAUTH_COLLECTIONS.refreshTokens).doc(input.tokenHash);
    const newAccessRef = this.col(OAUTH_COLLECTIONS.accessTokens).doc(
      input.newAccessRecord.tokenHash,
    );
    const newRefreshRef = this.col(OAUTH_COLLECTIONS.refreshTokens).doc(
      input.newRefreshRecord.tokenHash,
    );

    return this.db.runTransaction(async (tx) => {
      // Phase 1: Perform ALL reads before ANY writes (required by Firestore transactions).
      const refreshSnap = await tx.get(refreshRef);
      if (!refreshSnap.exists) {
        return { status: 'not_found' };
      }
      const existing = refreshSnap.data() as unknown as RefreshTokenRecord;
      if (existing.clientId !== input.clientId) {
        return { status: 'client_mismatch' };
      }

      const linkRef = this.col(OAUTH_COLLECTIONS.accountLinks).doc(existing.linkId);
      const linkSnap = await tx.get(linkRef);
      const link = linkSnap.exists
        ? (linkSnap.data() as unknown as AccountLinkRecord)
        : undefined;

      const successorRef =
        existing.rotated && existing.replacedByRefreshHash
          ? this.col(OAUTH_COLLECTIONS.refreshTokens).doc(existing.replacedByRefreshHash)
          : null;
      const successorSnap = successorRef ? await tx.get(successorRef) : null;
      const successor =
        successorSnap && successorSnap.exists
          ? (successorSnap.data() as unknown as RefreshTokenRecord)
          : undefined;

      const prevRefreshRef =
        !existing.rotated && existing.previousRefreshHash
          ? this.col(OAUTH_COLLECTIONS.refreshTokens).doc(existing.previousRefreshHash)
          : null;
      const prevRefreshSnap = prevRefreshRef ? await tx.get(prevRefreshRef) : null;
      const prevRefresh =
        prevRefreshSnap && prevRefreshSnap.exists
          ? (prevRefreshSnap.data() as unknown as RefreshTokenRecord)
          : undefined;

      // Phase 2: Pure validation (safe on automatic Firestore transaction retries).
      const boundResource = existing.resource ?? link?.resource ?? input.canonicalResource;
      if (
        tokenResourceMismatch(boundResource, input.canonicalResource, input.requestedResource)
      ) {
        return { status: 'resource_mismatch' };
      }
      if (existing.revoked) {
        return { status: 'revoked', familyId: existing.familyId };
      }
      if (existing.expiresAt <= input.now) {
        tx.update(refreshRef, {
          revoked: true,
          encryptedReplacement: null,
          replacementExpiresAt: null,
        });
        return { status: 'expired' };
      }
      if (!link || link.revoked || link.firebaseUid !== existing.firebaseUid) {
        return { status: 'account_link_revoked', familyId: existing.familyId };
      }

      // Phase 3: Atomic commit.
      if (!existing.rotated) {
        tx.update(refreshRef, {
          rotated: true,
          rotatedAt: input.now,
          replacedByRefreshHash: input.newRefreshRecord.tokenHash,
          replacedByAccessHash: input.newAccessRecord.tokenHash,
          encryptedReplacement: input.encryptedReplacement,
          replacementExpiresAt: input.now + input.graceWindowMs,
        });

        // Immediately invalidate previous token's encrypted replacement when R2 rotates to R3.
        if (prevRefreshRef && prevRefresh && prevRefresh.encryptedReplacement) {
          tx.update(prevRefreshRef, {
            encryptedReplacement: null,
            replacementExpiresAt: null,
          });
        }

        tx.update(
          linkRef,
          stripUndefined({
            updatedAt: input.now,
            resource: boundResource,
            ...(input.activeUserPatch
              ? {
                  email: input.activeUserPatch.email,
                  emailVerified: input.activeUserPatch.emailVerified,
                  displayName: input.activeUserPatch.displayName,
                }
              : {}),
          }),
        );

        tx.set(
          newAccessRef,
          stripUndefined({
            ...input.newAccessRecord,
            scopes: [...input.newAccessRecord.scopes],
          }),
        );
        tx.set(
          newRefreshRef,
          stripUndefined({
            ...input.newRefreshRecord,
            previousRefreshHash: existing.tokenHash,
            scopes: [...input.newRefreshRecord.scopes],
          }),
        );

        return { status: 'rotated', familyId: link.familyId, linkId: link.linkId };
      }

      // Already rotated: allow idempotent return ONLY within grace window while successor is unused.
      const withinGrace =
        typeof existing.rotatedAt === 'number' &&
        input.graceWindowMs > 0 &&
        input.now >= existing.rotatedAt - 5_000 &&
        input.now - existing.rotatedAt <= input.graceWindowMs &&
        typeof existing.replacementExpiresAt === 'number' &&
        existing.replacementExpiresAt > input.now;
      const successorValid = Boolean(
        successor &&
          !successor.rotated &&
          !successor.revoked &&
          successor.expiresAt > input.now &&
          successor.familyId === existing.familyId &&
          successor.clientId === input.clientId,
      );
      const hasCiphertext =
        typeof existing.encryptedReplacement === 'string' &&
        existing.encryptedReplacement.length > 0;

      if (withinGrace && successorValid && hasCiphertext) {
        return {
          status: 'idempotent_retry',
          familyId: existing.familyId,
          linkId: existing.linkId,
          clientId: existing.clientId,
          tokenHash: existing.tokenHash,
          resource: boundResource,
          encryptedReplacement: existing.encryptedReplacement!,
        };
      }

      // Genuine replay detected: atomically revoke account link so all family tokens fail immediately.
      tx.update(linkRef, {
        revoked: true,
        revokedAt: input.now,
        revokedReason: 'refresh_token_reuse',
        updatedAt: input.now,
      });
      tx.update(refreshRef, {
        revoked: true,
        encryptedReplacement: null,
        replacementExpiresAt: null,
      });
      if (successorRef && successor) {
        tx.update(successorRef, {
          revoked: true,
          encryptedReplacement: null,
          replacementExpiresAt: null,
        });
      }

      return { status: 'reuse_detected', familyId: existing.familyId, linkId: existing.linkId };
    });
  }

  async revokeFamily(familyId: string, reason = 'revoked'): Promise<number> {
    let count = 0;
    const now = Date.now();

    const linksSnap = await this.col(OAUTH_COLLECTIONS.accountLinks)
      .where('familyId', '==', familyId)
      .get();
    for (const doc of linksSnap.docs) {
      const data = doc.data() as unknown as AccountLinkRecord | undefined;
      if (data && !data.revoked) {
        await this.col(OAUTH_COLLECTIONS.accountLinks).doc(doc.id).update({
          revoked: true,
          revokedAt: now,
          revokedReason: reason,
          updatedAt: now,
        });
      }
    }

    const accessSnap = await this.col(OAUTH_COLLECTIONS.accessTokens)
      .where('familyId', '==', familyId)
      .get();
    for (const doc of accessSnap.docs) {
      const data = doc.data() as unknown as AccessTokenRecord | undefined;
      if (data && !data.revoked) {
        await this.col(OAUTH_COLLECTIONS.accessTokens).doc(doc.id).update({ revoked: true });
        count += 1;
      }
    }

    const refreshSnap = await this.col(OAUTH_COLLECTIONS.refreshTokens)
      .where('familyId', '==', familyId)
      .get();
    for (const doc of refreshSnap.docs) {
      const data = doc.data() as unknown as RefreshTokenRecord | undefined;
      if (data && !data.revoked) {
        await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(doc.id).update({
          revoked: true,
          encryptedReplacement: null,
          replacementExpiresAt: null,
        });
        count += 1;
      } else if (data && data.encryptedReplacement) {
        await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(doc.id).update({
          encryptedReplacement: null,
          replacementExpiresAt: null,
        });
      }
    }

    return count;
  }

  async revokeToken(rawToken: string, reason = 'rfc7009_revoke'): Promise<boolean> {
    const hash = sha256Hex(rawToken);
    const accessSnap = await this.col(OAUTH_COLLECTIONS.accessTokens).doc(hash).get();
    if (accessSnap.exists) {
      const access = accessSnap.data() as unknown as AccessTokenRecord;
      await this.revokeFamily(access.familyId, reason);
      return true;
    }
    const refreshSnap = await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(hash).get();
    if (refreshSnap.exists) {
      const refresh = refreshSnap.data() as unknown as RefreshTokenRecord;
      await this.revokeFamily(refresh.familyId, reason);
      return true;
    }
    return false;
  }

  async revokeAllForUser(firebaseUid: string, reason = 'user_revoke_all'): Promise<number> {
    let count = 0;
    const now = Date.now();

    const linksSnap = await this.col(OAUTH_COLLECTIONS.accountLinks)
      .where('firebaseUid', '==', firebaseUid)
      .get();
    for (const doc of linksSnap.docs) {
      const data = doc.data() as unknown as AccountLinkRecord | undefined;
      if (data && !data.revoked) {
        await this.col(OAUTH_COLLECTIONS.accountLinks).doc(doc.id).update({
          revoked: true,
          revokedAt: now,
          revokedReason: reason,
          updatedAt: now,
        });
      }
    }

    const accessSnap = await this.col(OAUTH_COLLECTIONS.accessTokens)
      .where('firebaseUid', '==', firebaseUid)
      .get();
    for (const doc of accessSnap.docs) {
      const data = doc.data() as unknown as AccessTokenRecord | undefined;
      if (data && !data.revoked) {
        await this.col(OAUTH_COLLECTIONS.accessTokens).doc(doc.id).update({ revoked: true });
        count += 1;
      }
    }

    const refreshSnap = await this.col(OAUTH_COLLECTIONS.refreshTokens)
      .where('firebaseUid', '==', firebaseUid)
      .get();
    for (const doc of refreshSnap.docs) {
      const data = doc.data() as unknown as RefreshTokenRecord | undefined;
      if (data && !data.revoked) {
        await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(doc.id).update({
          revoked: true,
          encryptedReplacement: null,
          replacementExpiresAt: null,
        });
        count += 1;
      } else if (data && data.encryptedReplacement) {
        await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(doc.id).update({
          encryptedReplacement: null,
          replacementExpiresAt: null,
        });
      }
    }

    return count;
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    const expirableCollections = [
      OAUTH_COLLECTIONS.pendingLogins,
      OAUTH_COLLECTIONS.authCodes,
      OAUTH_COLLECTIONS.accessTokens,
      OAUTH_COLLECTIONS.refreshTokens,
    ] as const;

    for (const colName of expirableCollections) {
      const snap = await this.col(colName).where('expiresAt', '<=', now).get();
      for (const doc of snap.docs) {
        await this.col(colName).doc(doc.id).delete();
      }
    }

    // Clear encrypted idempotent replacement payloads after their 30s grace window expires.
    const expiredReplacements = await this.col(OAUTH_COLLECTIONS.refreshTokens)
      .where('replacementExpiresAt', '<=', now)
      .get();
    for (const doc of expiredReplacements.docs) {
      const data = doc.data() as unknown as RefreshTokenRecord | undefined;
      if (data && (data.encryptedReplacement || typeof data.replacementExpiresAt === 'number')) {
        await this.col(OAUTH_COLLECTIONS.refreshTokens).doc(doc.id).update({
          encryptedReplacement: null,
          replacementExpiresAt: null,
        });
      }
    }
  }
}
