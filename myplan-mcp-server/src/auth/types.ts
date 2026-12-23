export type OAuthScope = 'myplan:read' | 'myplan:write';

export const ALL_SCOPES: OAuthScope[] = ['myplan:read', 'myplan:write'];

export interface AuthenticatedUser {
  /** Exact Firebase Auth UID of the authenticated MyPlan user. */
  firebaseUid: string;
  email: string;
  displayName: string | null;
  scopes: OAuthScope[];
  clientId: string;
  tokenId: string;
  familyId: string;
  /** Durable server-side account link ID binding this connection to firebaseUid. */
  linkId: string;
}

export interface AccountLinkRecord {
  linkId: string;
  familyId: string;
  clientId: string;
  firebaseUid: string;
  /** Verified Google/Firebase email snapshot for display/audit only (never used for lookup). */
  email: string;
  displayName: string | null;
  scopes: OAuthScope[];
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
  displayName: string | null;
  scopes: OAuthScope[];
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
  displayName: string | null;
  scopes: OAuthScope[];
  expiresAt: number;
  rotated: boolean;
  revoked: boolean;
}

export interface PendingLoginSession {
  nonceHash: string;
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
