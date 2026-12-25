import crypto from 'node:crypto';
import type {
  AccessTokenRecord,
  AccountLinkRecord,
  AuthorizationCodeRecord,
  PendingLoginSession,
  RefreshTokenRecord,
  RegisteredClient,
} from './types.js';

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateOpaqueToken(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(32).toString('base64url')}`;
}

export function computePkceS256Challenge(verifier: string): string {
  return crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

/**
 * Storage contract for OAuth 2.1 clients, pending logins, hashed tokens,
 * refresh-token families, and durable MyPlan Firebase UID account links.
 */
export interface OAuthStore {
  registerClient(client: RegisteredClient): Promise<void>;
  getClient(clientId: string): Promise<RegisteredClient | undefined>;
  countClients(): Promise<number>;

  savePendingLogin(session: PendingLoginSession): Promise<void>;
  peekPendingLogin(googleState: string, cookieNonce: string): Promise<PendingLoginSession | null>;
  consumePendingLogin(googleState: string, cookieNonce: string): Promise<PendingLoginSession | null>;

  saveAuthCode(record: AuthorizationCodeRecord): Promise<void>;
  consumeAuthCode(rawCode: string): Promise<AuthorizationCodeRecord | null>;

  saveAccountLink(record: AccountLinkRecord): Promise<void>;
  getAccountLink(linkId: string): Promise<AccountLinkRecord | null>;
  revokeAccountLink(linkId: string, reason?: string): Promise<boolean>;

  saveAccessToken(record: AccessTokenRecord): Promise<void>;
  getAccessToken(rawToken: string): Promise<AccessTokenRecord | null>;

  saveRefreshToken(record: RefreshTokenRecord): Promise<void>;
  getRefreshToken(rawToken: string): Promise<RefreshTokenRecord | null>;
  markRefreshTokenRotated(tokenHash: string): Promise<void>;
  markRefreshTokenRevoked(tokenHash: string): Promise<void>;

  revokeFamily(familyId: string, reason?: string): Promise<number>;
  revokeToken(rawToken: string, reason?: string): Promise<boolean>;
  revokeAllForUser(firebaseUid: string, reason?: string): Promise<number>;
  purgeExpired(now?: number): Promise<void>;
}

/**
 * Bounded, in-memory OAuth store storing only SHA-256 hashes of opaque tokens,
 * authorization codes, and client secrets. Used for unit tests and local
 * non-Firebase development. Production runs with `FirestoreOAuthStore`.
 */
export class OAuthTokenStore implements OAuthStore {
  private readonly clients = new Map<string, RegisteredClient>();
  private readonly pendingLogins = new Map<string, PendingLoginSession>();
  private readonly authCodes = new Map<string, AuthorizationCodeRecord>();
  private readonly accountLinks = new Map<string, AccountLinkRecord>();
  private readonly accessTokens = new Map<string, AccessTokenRecord>();
  private readonly refreshTokens = new Map<string, RefreshTokenRecord>();

  private readonly maxPendingLogins = 1000;
  private readonly maxClients = 500;

  async registerClient(client: RegisteredClient): Promise<void> {
    if (this.clients.size >= this.maxClients && !this.clients.has(client.clientId)) {
      const oldestKey = this.clients.keys().next().value;
      if (oldestKey) this.clients.delete(oldestKey);
    }
    this.clients.set(client.clientId, { ...client, redirectUris: [...client.redirectUris] });
  }

  async getClient(clientId: string): Promise<RegisteredClient | undefined> {
    const record = this.clients.get(clientId);
    return record ? { ...record, redirectUris: [...record.redirectUris] } : undefined;
  }

  async countClients(): Promise<number> {
    return this.clients.size;
  }

  async savePendingLogin(session: PendingLoginSession): Promise<void> {
    const now = Date.now();
    for (const [key, entry] of this.pendingLogins.entries()) {
      if (entry.expiresAt <= now) this.pendingLogins.delete(key);
    }
    while (this.pendingLogins.size >= this.maxPendingLogins) {
      const oldestKey = this.pendingLogins.keys().next().value;
      if (!oldestKey) break;
      this.pendingLogins.delete(oldestKey);
    }
    this.pendingLogins.set(session.googleState, { ...session, scopes: [...session.scopes] });
  }

  async peekPendingLogin(
    googleState: string,
    cookieNonce: string,
  ): Promise<PendingLoginSession | null> {
    const entry = this.pendingLogins.get(googleState);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.pendingLogins.delete(googleState);
      return null;
    }
    if (!timingSafeEqualHex(entry.nonceHash, sha256Hex(cookieNonce))) return null;
    return { ...entry, scopes: [...entry.scopes] };
  }

  async consumePendingLogin(
    googleState: string,
    cookieNonce: string,
  ): Promise<PendingLoginSession | null> {
    const entry = this.pendingLogins.get(googleState);
    if (!entry) return null;
    this.pendingLogins.delete(googleState); // single-use
    if (entry.expiresAt <= Date.now()) return null;
    if (!timingSafeEqualHex(entry.nonceHash, sha256Hex(cookieNonce))) return null;
    return { ...entry, scopes: [...entry.scopes] };
  }

  async saveAuthCode(record: AuthorizationCodeRecord): Promise<void> {
    this.authCodes.set(record.codeHash, { ...record, scopes: [...record.scopes] });
  }

  async consumeAuthCode(rawCode: string): Promise<AuthorizationCodeRecord | null> {
    const hash = sha256Hex(rawCode);
    const record = this.authCodes.get(hash);
    if (!record) return null;
    if (record.used || record.expiresAt <= Date.now()) {
      this.authCodes.delete(hash);
      return null;
    }
    record.used = true;
    this.authCodes.delete(hash);
    return { ...record, scopes: [...record.scopes] };
  }

  async saveAccountLink(record: AccountLinkRecord): Promise<void> {
    this.accountLinks.set(record.linkId, { ...record, scopes: [...record.scopes] });
  }

  async getAccountLink(linkId: string): Promise<AccountLinkRecord | null> {
    const record = this.accountLinks.get(linkId);
    return record ? { ...record, scopes: [...record.scopes] } : null;
  }

  async revokeAccountLink(linkId: string, reason = 'revoked'): Promise<boolean> {
    const record = this.accountLinks.get(linkId);
    if (!record) return false;
    if (!record.revoked) {
      const now = Date.now();
      record.revoked = true;
      record.revokedAt = now;
      record.revokedReason = reason;
      record.updatedAt = now;
    }
    await this.revokeFamily(record.familyId, reason);
    return true;
  }

  async saveAccessToken(record: AccessTokenRecord): Promise<void> {
    this.accessTokens.set(record.tokenHash, { ...record, scopes: [...record.scopes] });
  }

  async getAccessToken(rawToken: string): Promise<AccessTokenRecord | null> {
    const record = this.accessTokens.get(sha256Hex(rawToken));
    if (!record) return null;
    if (record.revoked || record.expiresAt <= Date.now()) {
      return null;
    }
    return { ...record, scopes: [...record.scopes] };
  }

  async saveRefreshToken(record: RefreshTokenRecord): Promise<void> {
    this.refreshTokens.set(record.tokenHash, { ...record, scopes: [...record.scopes] });
  }

  async getRefreshToken(rawToken: string): Promise<RefreshTokenRecord | null> {
    const record = this.refreshTokens.get(sha256Hex(rawToken));
    return record ? { ...record, scopes: [...record.scopes] } : null;
  }

  async markRefreshTokenRotated(tokenHash: string): Promise<void> {
    const record = this.refreshTokens.get(tokenHash);
    if (record) record.rotated = true;
  }

  async markRefreshTokenRevoked(tokenHash: string): Promise<void> {
    const record = this.refreshTokens.get(tokenHash);
    if (record) record.revoked = true;
  }

  async revokeFamily(familyId: string, reason = 'revoked'): Promise<number> {
    let count = 0;
    const now = Date.now();
    for (const link of this.accountLinks.values()) {
      if (link.familyId === familyId && !link.revoked) {
        link.revoked = true;
        link.revokedAt = now;
        link.revokedReason = reason;
        link.updatedAt = now;
      }
    }
    for (const record of this.accessTokens.values()) {
      if (record.familyId === familyId && !record.revoked) {
        record.revoked = true;
        count += 1;
      }
    }
    for (const record of this.refreshTokens.values()) {
      if (record.familyId === familyId && !record.revoked) {
        record.revoked = true;
        count += 1;
      }
    }
    return count;
  }

  async revokeToken(rawToken: string, reason = 'rfc7009_revoke'): Promise<boolean> {
    const hash = sha256Hex(rawToken);
    const access = this.accessTokens.get(hash);
    if (access) {
      await this.revokeFamily(access.familyId, reason);
      return true;
    }
    const refresh = this.refreshTokens.get(hash);
    if (refresh) {
      await this.revokeFamily(refresh.familyId, reason);
      return true;
    }
    return false;
  }

  async revokeAllForUser(firebaseUid: string, reason = 'user_revoke_all'): Promise<number> {
    let count = 0;
    const now = Date.now();
    for (const link of this.accountLinks.values()) {
      if (link.firebaseUid === firebaseUid && !link.revoked) {
        link.revoked = true;
        link.revokedAt = now;
        link.revokedReason = reason;
        link.updatedAt = now;
      }
    }
    for (const record of this.accessTokens.values()) {
      if (record.firebaseUid === firebaseUid && !record.revoked) {
        record.revoked = true;
        count += 1;
      }
    }
    for (const record of this.refreshTokens.values()) {
      if (record.firebaseUid === firebaseUid && !record.revoked) {
        record.revoked = true;
        count += 1;
      }
    }
    return count;
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    for (const [k, v] of this.pendingLogins.entries()) {
      if (v.expiresAt <= now) this.pendingLogins.delete(k);
    }
    for (const [k, v] of this.authCodes.entries()) {
      if (v.expiresAt <= now || v.used) this.authCodes.delete(k);
    }
    for (const [k, v] of this.accessTokens.entries()) {
      if (v.expiresAt <= now) this.accessTokens.delete(k);
    }
    for (const [k, v] of this.refreshTokens.entries()) {
      if (v.expiresAt <= now) this.refreshTokens.delete(k);
    }
  }
}
