export type OAuthScope = 'openid' | 'email' | 'myplan:read' | 'myplan:write';

export const MCP_DATA_SCOPES: OAuthScope[] = ['myplan:read', 'myplan:write'];
export const ALL_SCOPES: OAuthScope[] = ['openid', 'email', 'myplan:read', 'myplan:write'];

export interface AuthenticatedUser {
  /** Exact Firebase Auth UID of the authenticated MyPlan user. */
  firebaseUid: string;
  email: string;
  /** True only when the user's email was genuinely verified via Google Sign-In. */
  emailVerified: boolean;
  displayName: string | null;
  scopes: OAuthScope[];
  clientId: string;
  tokenId: string;
  familyId: string;
  /** Durable server-side account link ID binding this connection to firebaseUid. */
  linkId: string;
  /** RFC 8707 protected resource identifier this token is bound to. */
  resource?: string;
}

export interface AccountLinkRecord {
  linkId: string;
  familyId: string;
  clientId: string;
  firebaseUid: string;
  /** Verified Google/Firebase email snapshot for display/audit only (never used for lookup). */
  email: string;
  /** True only when Google ID token verification confirmed email_verified === true. */
  emailVerified?: boolean;
  displayName: string | null;
  scopes: OAuthScope[];
  resource?: string;
  createdAt: number;
  updatedAt: number;
  revoked: boolean;
  revokedAt?: number;
  revokedReason?: string;
}

export interface RegisteredClient {
  clientId: string;
  clientSecretHash: string | null;
  clientName: string;
  redirectUris: string[];
  createdAt: number;
}

export interface AuthorizationCodeRecord {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  scopes: OAuthScope[];
  firebaseUid: string;
  email: string;
  emailVerified?: boolean;
  displayName: string | null;
  linkId?: string;
  resource?: string;
  expiresAt: number;
  used: boolean;
}

export interface AccessTokenRecord {
  tokenId: string;
  tokenHash: string;
  familyId: string;
  linkId: string;
  clientId: string;
  firebaseUid: string;
  email: string;
  emailVerified?: boolean;
  displayName: string | null;
  scopes: OAuthScope[];
  resource?: string;
  expiresAt: number;
  revoked: boolean;
}

export interface RefreshTokenRecord {
  tokenId: string;
  tokenHash: string;
  familyId: string;
  linkId: string;
  clientId: string;
  firebaseUid: string;
  email: string;
  emailVerified?: boolean;
  displayName: string | null;
  scopes: OAuthScope[];
  resource?: string;
  expiresAt: number;
  rotated: boolean;
  rotatedAt?: number;
  previousRefreshHash?: string;
  replacedByRefreshHash?: string;
  replacedByAccessHash?: string;
  encryptedReplacement?: string | null;
  replacementExpiresAt?: number | null;
  revoked: boolean;
}

export interface PendingLoginSession {
  nonceHash: string;
  purpose?: 'oauth_connect' | 'confirmation_review';
  confirmationTokenHash?: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  clientState: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  scopes: OAuthScope[];
  resource?: string;
  googleState: string;
  expiresAt: number;
}
