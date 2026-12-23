import type { Auth } from 'firebase-admin/auth';
import type { ServerConfig } from '../config/env.js';

export interface VerifiedIdentity {
  firebaseUid: string;
  email: string;
  displayName: string | null;
}

export type IdentityErrorCode =
  | 'config_error'
  | 'oauth_exchange_failed'
  | 'invalid_google_token'
  | 'unverified_email'
  | 'user_not_found'
  | 'user_disabled';

export class IdentityVerificationError extends Error {
  constructor(
    public readonly code: IdentityErrorCode,
    message: string,
    public readonly statusCode: number = 403,
  ) {
    super(message);
    this.name = 'IdentityVerificationError';
  }
}

export interface IdentityVerifier {
  /**
   * Exchanges a Google OAuth authorization code for verified user identity and
   * resolves it strictly to the existing Firebase Authentication UID via
   * `getUserByEmail`. Never creates new Firebase users.
   */
  exchangeGoogleCodeAndResolveFirebaseUid(
    code: string,
    redirectUri: string,
  ): Promise<VerifiedIdentity>;

  /**
   * Confirms an already-linked Firebase user still exists and is not disabled.
   * Used during refresh-token rotation so deleted/disabled accounts lose access.
   */
  assertFirebaseUserActive(firebaseUid: string): Promise<VerifiedIdentity>;
}

function getFirebaseErrorCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const code = (err as { code?: unknown }).code;
  return typeof code === 'string' ? code : undefined;
}

/**
 * Production verifier using Google OAuth 2.0 token exchange + ID token
 * verification + Firebase Admin Auth (`getUserByEmail` / `getUser`).
 * Guarantees we never trust an unverified email, caller-supplied UID/email,
 * or auto-created accounts. Never logs tokens or credentials.
 */
export class GoogleFirebaseIdentityVerifier implements IdentityVerifier {
  constructor(
    private readonly config: ServerConfig,
    private readonly firebaseAuth: Auth,
  ) {}

  async exchangeGoogleCodeAndResolveFirebaseUid(
    code: string,
    redirectUri: string,
  ): Promise<VerifiedIdentity> {
    if (!this.config.googleOAuthClientId || !this.config.googleOAuthClientSecret) {
      throw new IdentityVerificationError(
        'config_error',
        'GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET must be configured on the server.',
        500,
      );
    }

    const tokenResp = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: this.config.googleOAuthClientId,
        client_secret: this.config.googleOAuthClientSecret,
        redirect_uri: redirectUri,
      }),
    });

    if (!tokenResp.ok) {
      throw new IdentityVerificationError(
        'oauth_exchange_failed',
        'Failed to exchange Google OAuth authorization code.',
        400,
      );
    }

    const tokenJson = (await tokenResp.json()) as { id_token?: string };
    if (!tokenJson.id_token) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google token response did not include an id_token.',
        400,
      );
    }

    // Verify Google ID token signature, expiry, issuer, and audience.
    const verifyResp = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(tokenJson.id_token)}`,
    );
    if (!verifyResp.ok) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google ID token verification failed.',
        403,
      );
    }

    const claims = (await verifyResp.json()) as {
      aud?: string;
      email?: string;
      email_verified?: string | boolean;
      name?: string;
      iss?: string;
      exp?: string;
    };

    const validIssuers = new Set(['https://accounts.google.com', 'accounts.google.com']);
    const isEmailVerified = claims.email_verified === true || claims.email_verified === 'true';

    if (
      claims.aud !== this.config.googleOAuthClientId ||
      !claims.iss ||
      !validIssuers.has(claims.iss)
    ) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google identity token failed issuer or audience verification.',
        403,
      );
    }

    if (claims.exp && Number(claims.exp) * 1000 <= Date.now()) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google identity token has expired.',
        403,
      );
    }

    if (!claims.email || !isEmailVerified) {
      throw new IdentityVerificationError(
        'unverified_email',
        'A verified Google email address is required to connect MyPlan.',
        403,
      );
    }

    // Resolve strictly to the EXISTING MyPlan Firebase user record.
    // Never create unknown accounts or grant access based solely on a Firestore email field.
    let firebaseUser;
    try {
      firebaseUser = await this.firebaseAuth.getUserByEmail(claims.email);
    } catch (err) {
      if (getFirebaseErrorCode(err) === 'auth/user-not-found') {
        throw new IdentityVerificationError(
          'user_not_found',
          'No existing MyPlan account was found for this Google email. Please sign up in the MyPlan Android app first.',
          403,
        );
      }
      throw new IdentityVerificationError(
        'oauth_exchange_failed',
        'Unable to verify the MyPlan Firebase user record at this time.',
        500,
      );
    }

    if (firebaseUser.disabled) {
      throw new IdentityVerificationError(
        'user_disabled',
        'This MyPlan Firebase account is disabled.',
        403,
      );
    }

    if (!firebaseUser.uid) {
      throw new IdentityVerificationError(
        'user_not_found',
        'The matched Firebase user record is missing a valid UID.',
        403,
      );
    }

    return {
      firebaseUid: firebaseUser.uid,
      email: firebaseUser.email ?? claims.email,
      displayName: firebaseUser.displayName ?? claims.name ?? null,
    };
  }

  async assertFirebaseUserActive(firebaseUid: string): Promise<VerifiedIdentity> {
    let firebaseUser;
    try {
      firebaseUser = await this.firebaseAuth.getUser(firebaseUid);
    } catch (err) {
      if (getFirebaseErrorCode(err) === 'auth/user-not-found') {
        throw new IdentityVerificationError(
          'user_not_found',
          'The linked MyPlan Firebase account no longer exists.',
          403,
        );
      }
      throw new IdentityVerificationError(
        'oauth_exchange_failed',
        'Unable to verify the linked MyPlan Firebase account status.',
        500,
      );
    }

    if (firebaseUser.disabled) {
      throw new IdentityVerificationError(
        'user_disabled',
        'The linked MyPlan Firebase account is disabled.',
        403,
      );
    }

    return {
      firebaseUid: firebaseUser.uid,
      email: firebaseUser.email ?? '',
      displayName: firebaseUser.displayName ?? null,
    };
  }
}
