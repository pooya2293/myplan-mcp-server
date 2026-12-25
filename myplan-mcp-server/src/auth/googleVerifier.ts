import crypto from 'node:crypto';
import type { Auth } from 'firebase-admin/auth';
import type { ServerConfig } from '../config/env.js';

export const GOOGLE_JWKS_URI = 'https://www.googleapis.com/oauth2/v3/certs';
const VALID_GOOGLE_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);
const CLOCK_SKEW_SECONDS = 30;
const DEFAULT_JWKS_CACHE_SECONDS = 3600;
const MIN_JWKS_CACHE_SECONDS = 60;
const MAX_JWKS_CACHE_SECONDS = 86_400;

export interface VerifiedIdentity {
  firebaseUid: string;
  email: string;
  emailVerified: boolean;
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

interface GoogleJwk extends crypto.JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
  kty?: string;
}

interface GoogleJwtHeader {
  alg?: unknown;
  kid?: unknown;
}

interface GoogleIdTokenClaims {
  iss?: unknown;
  aud?: unknown;
  sub?: unknown;
  email?: unknown;
  email_verified?: unknown;
  name?: unknown;
  exp?: unknown;
  nbf?: unknown;
  iat?: unknown;
}

interface CachedJwks {
  keys: Map<string, crypto.KeyObject>;
  expiresAt: number;
}

function getFirebaseErrorCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const code = (err as { code?: unknown }).code;
  return typeof code === 'string' ? code : undefined;
}

function decodeBase64UrlJson<T>(segment: string): T | null {
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
      return null;
    }
    const decoded = Buffer.from(segment, 'base64url').toString('utf8');
    const parsed: unknown = JSON.parse(decoded);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return parsed as T;
  } catch {
    return null;
  }
}

function parseCacheControlMaxAgeSeconds(header: string | null): number {
  if (!header) return DEFAULT_JWKS_CACHE_SECONDS;
  const match = /max-age\s*=\s*(\d+)/i.exec(header);
  if (!match || !match[1]) return DEFAULT_JWKS_CACHE_SECONDS;
  const parsed = Number.parseInt(match[1], 10);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_JWKS_CACHE_SECONDS;
  return Math.min(MAX_JWKS_CACHE_SECONDS, Math.max(MIN_JWKS_CACHE_SECONDS, parsed));
}

/**
 * Production verifier using Google OAuth 2.0 token exchange, local RS256 ID
 * token cryptographic verification against Google's official JWKS endpoint,
 * and Firebase Admin Auth (`getUserByEmail` / `getUser`).
 * Guarantees we never trust an unverified email, caller-supplied UID/email,
 * or auto-created accounts. Never logs tokens or credentials.
 */
export class GoogleFirebaseIdentityVerifier implements IdentityVerifier {
  private jwksCache: CachedJwks | null = null;
  private jwksRefreshInFlight: Promise<CachedJwks> | null = null;

  constructor(
    private readonly config: ServerConfig,
    private readonly firebaseAuth: Auth,
    private readonly jwksUri: string = GOOGLE_JWKS_URI,
  ) {}

  private async fetchJwks(): Promise<CachedJwks> {
    if (this.jwksRefreshInFlight) {
      return this.jwksRefreshInFlight;
    }

    const refreshPromise = (async () => {
      const resp = await fetch(this.jwksUri, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (!resp.ok) {
        throw new IdentityVerificationError(
          'invalid_google_token',
          'Unable to fetch Google signing keys for ID token verification.',
          502,
        );
      }
      const body = (await resp.json()) as { keys?: unknown };
      if (!Array.isArray(body.keys)) {
        throw new IdentityVerificationError(
          'invalid_google_token',
          'Google JWKS response was malformed.',
          502,
        );
      }

      const keys = new Map<string, crypto.KeyObject>();
      for (const rawKey of body.keys) {
        if (!rawKey || typeof rawKey !== 'object') continue;
        const jwk = rawKey as GoogleJwk;
        if (
          jwk.kty !== 'RSA' ||
          typeof jwk.kid !== 'string' ||
          jwk.kid.length === 0 ||
          (jwk.alg !== undefined && jwk.alg !== 'RS256') ||
          (jwk.use !== undefined && jwk.use !== 'sig')
        ) {
          continue;
        }
        try {
          const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
          keys.set(jwk.kid, publicKey);
        } catch {
          // Skip unparseable key entries while keeping valid rotation keys.
        }
      }

      if (keys.size === 0) {
        throw new IdentityVerificationError(
          'invalid_google_token',
          'Google JWKS response did not contain any usable RS256 signing keys.',
          502,
        );
      }

      const maxAgeSeconds = parseCacheControlMaxAgeSeconds(resp.headers.get('cache-control'));
      const cacheEntry: CachedJwks = {
        keys,
        expiresAt: Date.now() + maxAgeSeconds * 1000,
      };
      this.jwksCache = cacheEntry;
      return cacheEntry;
    })();

    this.jwksRefreshInFlight = refreshPromise;
    try {
      return await refreshPromise;
    } finally {
      this.jwksRefreshInFlight = null;
    }
  }

  private async getSigningKey(kid: string): Promise<crypto.KeyObject> {
    const now = Date.now();
    if (this.jwksCache && this.jwksCache.expiresAt > now) {
      const cached = this.jwksCache.keys.get(kid);
      if (cached) return cached;
    }

    // Refresh once on cache miss or unknown kid (handles Google key rotation).
    const refreshed = await this.fetchJwks();
    const key = refreshed.keys.get(kid);
    if (!key) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google ID token signing key ID is unrecognized.',
        403,
      );
    }
    return key;
  }

  async verifyGoogleIdToken(idToken: string): Promise<{
    sub: string;
    email: string;
    name: string | null;
  }> {
    const parts = idToken.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google ID token format is invalid.',
        403,
      );
    }

    const [headerB64, payloadB64, signatureB64] = parts;
    const header = decodeBase64UrlJson<GoogleJwtHeader>(headerB64);
    if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || header.kid.length === 0) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google ID token must use RS256 and include a valid kid header.',
        403,
      );
    }

    let signature: Buffer;
    try {
      if (!/^[A-Za-z0-9_-]+$/.test(signatureB64)) {
        throw new Error('Invalid base64url signature');
      }
      signature = Buffer.from(signatureB64, 'base64url');
    } catch {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google ID token signature encoding is invalid.',
        403,
      );
    }

    const publicKey = await this.getSigningKey(header.kid);
    const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
    const isSignatureValid = crypto.verify('RSA-SHA256', signingInput, publicKey, signature);
    if (!isSignatureValid) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google ID token signature verification failed.',
        403,
      );
    }

    const claims = decodeBase64UrlJson<GoogleIdTokenClaims>(payloadB64);
    if (!claims) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google ID token payload could not be decoded.',
        403,
      );
    }

    if (
      claims.aud !== this.config.googleOAuthClientId ||
      typeof claims.iss !== 'string' ||
      !VALID_GOOGLE_ISSUERS.has(claims.iss)
    ) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google identity token failed issuer or audience verification.',
        403,
      );
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google identity token is missing a valid exp claim.',
        403,
      );
    }
    if (claims.exp + CLOCK_SKEW_SECONDS <= nowSec) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google identity token has expired.',
        403,
      );
    }

    if (claims.nbf !== undefined) {
      if (
        typeof claims.nbf !== 'number' ||
        !Number.isFinite(claims.nbf) ||
        claims.nbf - CLOCK_SKEW_SECONDS > nowSec
      ) {
        throw new IdentityVerificationError(
          'invalid_google_token',
          'Google identity token is not yet valid.',
          403,
        );
      }
    }

    if (claims.iat !== undefined) {
      if (
        typeof claims.iat !== 'number' ||
        !Number.isFinite(claims.iat) ||
        claims.iat - CLOCK_SKEW_SECONDS > nowSec
      ) {
        throw new IdentityVerificationError(
          'invalid_google_token',
          'Google identity token has an invalid iat claim.',
          403,
        );
      }
    }

    if (typeof claims.sub !== 'string' || claims.sub.length === 0) {
      throw new IdentityVerificationError(
        'invalid_google_token',
        'Google identity token is missing a valid sub claim.',
        403,
      );
    }

    if (typeof claims.email !== 'string' || claims.email.length === 0 || claims.email_verified !== true) {
      throw new IdentityVerificationError(
        'unverified_email',
        'A verified Google email address is required to connect MyPlan.',
        403,
      );
    }

    return {
      sub: claims.sub,
      email: claims.email,
      name: typeof claims.name === 'string' && claims.name.length > 0 ? claims.name : null,
    };
  }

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

    // Verify Google ID token cryptographically against Google's official JWKS.
    const claims = await this.verifyGoogleIdToken(tokenJson.id_token);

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
      // claims.email_verified === true was strictly enforced by verifyGoogleIdToken().
      emailVerified: true,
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
      emailVerified: firebaseUser.emailVerified === true,
      displayName: firebaseUser.displayName ?? null,
    };
  }
}
