import crypto from 'node:crypto';
import type { ServerConfig } from '../config/env.js';
import { IdentityVerificationError, type IdentityVerifier } from './googleVerifier.js';
import {
  computePkceS256Challenge,
  generateOpaqueToken,
  sha256Hex,
  timingSafeEqualHex,
  type OAuthStore,
} from './tokenStore.js';
import {
  ALL_SCOPES,
  MCP_DATA_SCOPES,
  type AccountLinkRecord,
  type AuthenticatedUser,
  type OAuthScope,
  type RegisteredClient,
} from './types.js';

export const REFRESH_ROTATION_GRACE_MS = 30_000;
const REPLACEMENT_CIPHER_VERSION = 'v1';
const REPLACEMENT_HKDF_SALT = 'myplan-mcp-oauth-refresh-v1';
const REPLACEMENT_HKDF_INFO = 'refresh-replacement-aes-256-gcm';

export class OAuthError extends Error {
  constructor(
    public readonly oauthError: string,
    message: string,
    public readonly statusCode = 400,
    public readonly diagnosticReason?: string,
  ) {
    super(message);
    this.name = 'OAuthError';
  }
}

export function deriveRefreshEncryptionKey(tokenSigningSecret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(tokenSigningSecret, 'utf8'),
      Buffer.from(REPLACEMENT_HKDF_SALT, 'utf8'),
      Buffer.from(REPLACEMENT_HKDF_INFO, 'utf8'),
      32,
    ),
  );
}

function buildReplacementAad(tokenHash: string, familyId: string, clientId: string): Buffer {
  return Buffer.from(`${REPLACEMENT_CIPHER_VERSION}|${tokenHash}|${familyId}|${clientId}`, 'utf8');
}

export function encryptReplacementTokenPair(
  pair: TokenPairResponse,
  binding: { tokenHash: string; familyId: string; clientId: string },
  encryptionKey: Buffer,
): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey, iv);
  cipher.setAAD(buildReplacementAad(binding.tokenHash, binding.familyId, binding.clientId));
  const plaintext = Buffer.from(JSON.stringify(pair), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return [
    REPLACEMENT_CIPHER_VERSION,
    iv.toString('base64url'),
    authTag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join('.');
}

export function decryptReplacementTokenPair(
  encoded: string,
  binding: { tokenHash: string; familyId: string; clientId: string },
  encryptionKey: Buffer,
): TokenPairResponse | null {
  const parts = encoded.split('.');
  if (parts.length !== 4 || parts[0] !== REPLACEMENT_CIPHER_VERSION) {
    return null;
  }
  const [, ivB64, tagB64, ctB64] = parts;
  if (!ivB64 || !tagB64 || !ctB64) {
    return null;
  }
  try {
    const iv = Buffer.from(ivB64, 'base64url');
    const authTag = Buffer.from(tagB64, 'base64url');
    const ciphertext = Buffer.from(ctB64, 'base64url');
    if (iv.length !== 12 || authTag.length !== 16 || ciphertext.length === 0) {
      return null;
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey, iv);
    decipher.setAAD(buildReplacementAad(binding.tokenHash, binding.familyId, binding.clientId));
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed: unknown = JSON.parse(plaintext.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    const candidate = parsed as Record<string, unknown>;
    if (
      typeof candidate['access_token'] !== 'string' ||
      candidate['token_type'] !== 'Bearer' ||
      typeof candidate['expires_in'] !== 'number' ||
      !Number.isFinite(candidate['expires_in']) ||
      typeof candidate['refresh_token'] !== 'string' ||
      typeof candidate['scope'] !== 'string'
    ) {
      return null;
    }
    return {
      access_token: candidate['access_token'],
      token_type: 'Bearer',
      expires_in: candidate['expires_in'],
      refresh_token: candidate['refresh_token'],
      scope: candidate['scope'],
    };
  } catch {
    return null;
  }
}

export interface TokenPairResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  refresh_token: string;
  scope: string;
}

export interface RedirectUriDiagnostic {
  protocol: 'https' | 'http' | 'other';
  hostClass: 'chatgpt' | 'chat_openai' | 'localhost' | 'loopback' | 'other';
  hasPort: boolean;
  pathClass:
    | 'root'
    | 'connector_platform_exact'
    | 'connector_platform_subpath'
    | 'connector_oauth'
    | 'aip_subpath'
    | 'oauth_callback_exact'
    | 'oauth_callback_subpath'
    | 'loopback_callback_exact'
    | 'loopback_auth_callback_exact'
    | 'loopback_callback_other'
    | 'loopback_oauth'
    | 'loopback_single_segment'
    | 'loopback_multi_segment'
    | 'other'
    | 'invalid_url';
  hasQuery: boolean;
  hasFragment: boolean;
  hasCredentials: boolean;
  allowed: boolean;
}

export interface LocalLoopbackDiagnostic {
  index: number;
  redirectUriCount: number;
  hostClass: 'localhost' | 'loopback';
  pathname: string;
  hasPort: boolean;
}

const STRICT_LOOPBACK_CALLBACK_URI_PATTERN =
  /^http:\/\/(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})\/callback\/([A-Za-z0-9_-]{8,128})$/;

function isAllowedLoopbackCallbackUri(uri: string, parsed: URL): boolean {
  const match = STRICT_LOOPBACK_CALLBACK_URI_PATTERN.exec(uri);
  if (!match) {
    return false;
  }
  const [, rawHost, rawPort, token] = match;
  if (!rawHost || !rawPort || !token) {
    return false;
  }
  const portNum = Number(rawPort);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return false;
  }
  return (
    parsed.protocol === 'http:' &&
    parsed.hostname === rawHost &&
    parsed.port === rawPort &&
    parsed.pathname === `/callback/${token}` &&
    parsed.search === '' &&
    parsed.hash === '' &&
    parsed.username === '' &&
    parsed.password === ''
  );
}

export class OAuthService {
  private readonly seedPromise: Promise<void>;
  private readonly refreshEncryptionKey: Buffer;

  constructor(
    private readonly config: ServerConfig,
    private readonly store: OAuthStore,
    private readonly verifier: IdentityVerifier | null,
  ) {
    this.refreshEncryptionKey = deriveRefreshEncryptionKey(config.tokenSigningSecret);
    // Seed any pre-configured allowed clients with no hardcoded secrets.
    this.seedPromise = this.seedAllowedClients();
  }

  private async seedAllowedClients(): Promise<void> {
    for (const clientId of this.config.oauthAllowedClientIds) {
      const existing = await this.store.getClient(clientId);
      if (!existing) {
        await this.store.registerClient({
          clientId,
          clientSecretHash: null,
          clientName: 'Pre-registered MCP Client',
          redirectUris: Array.from(
            new Set([
              ...this.config.oauthAllowedRedirectUris,
              ...this.config.oauthAllowedRedirectPrefixes,
            ]),
          ),
          createdAt: Date.now(),
        });
      }
    }
  }

  private async ensureSeeded(): Promise<void> {
    await this.seedPromise;
  }

  getCanonicalResourceUri(): string {
    return `${this.config.publicBaseUrl}/mcp`;
  }

  /**
   * Validates an RFC 8707 `resource` parameter against this server's canonical
   * protected MCP resource URI (`${PUBLIC_BASE_URL}/mcp`).
   * If omitted, returns the canonical resource URI for compatibility with
   * clients that rely on protected-resource metadata discovery.
   */
  validateResource(resource?: string): string {
    const canonical = this.getCanonicalResourceUri();
    if (resource === undefined || resource.trim().length === 0) {
      return canonical;
    }

    let parsed: URL;
    try {
      parsed = new URL(resource.trim());
    } catch {
      throw new OAuthError('invalid_target', 'Invalid OAuth resource URI.', 400);
    }

    if (parsed.username || parsed.password || parsed.hash || parsed.search) {
      throw new OAuthError(
        'invalid_target',
        'OAuth resource URI must not contain credentials, query strings, or fragments.',
        400,
      );
    }

    const normalized = parsed.toString().replace(/\/+$/, '');
    if (normalized !== canonical) {
      throw new OAuthError(
        'invalid_target',
        'Requested OAuth resource does not match this MyPlan MCP server.',
        400,
      );
    }

    return canonical;
  }

  getGoogleCallbackUri(): string {
    return `${this.config.publicBaseUrl}/oauth/google/callback`;
  }

  getAuthorizationServerMetadata() {
    const base = this.config.publicBaseUrl;
    return {
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
      userinfo_endpoint: `${base}/oauth/userinfo`,
      revocation_endpoint: `${base}/oauth/revoke`,
      ...(this.config.oauthEnableDcr ? { registration_endpoint: `${base}/oauth/register` } : {}),
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
      scopes_supported: ALL_SCOPES,
    };
  }

  /**
   * OpenID Connect discovery metadata (honestly advertising only supported
   * OAuth 2.1 + UserInfo capabilities — no fake JWT id_token signing claims).
   */
  getOpenIdConfiguration() {
    const base = this.config.publicBaseUrl;
    return {
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
      userinfo_endpoint: `${base}/oauth/userinfo`,
      revocation_endpoint: `${base}/oauth/revoke`,
      ...(this.config.oauthEnableDcr ? { registration_endpoint: `${base}/oauth/register` } : {}),
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
      subject_types_supported: ['pairwise'],
      scopes_supported: ALL_SCOPES,
      claims_supported: ['sub', 'email', 'email_verified'],
    };
  }

  /**
   * Derives a stable, opaque subject identifier for public OIDC UserInfo responses
   * so internal Firebase UIDs and Google account IDs are never exposed.
   */
  deriveOpaqueSubject(firebaseUid: string): string {
    const digest = crypto
      .createHmac('sha256', this.config.tokenSigningSecret)
      .update(`myplan-oidc-sub:${firebaseUid}`, 'utf8')
      .digest('hex')
      .slice(0, 32);
    return `mp_sub_${digest}`;
  }

  buildUserInfoResponse(user: AuthenticatedUser): {
    sub: string;
    email?: string;
    email_verified?: boolean;
  } {
    const claims: { sub: string; email?: string; email_verified?: boolean } = {
      sub: this.deriveOpaqueSubject(user.firebaseUid),
    };
    if (user.scopes.includes('email') && user.email) {
      claims.email = user.email;
      claims.email_verified = user.emailVerified === true;
    }
    return claims;
  }

  getProtectedResourceMetadata() {
    const base = this.config.publicBaseUrl;
    return {
      resource: this.getCanonicalResourceUri(),
      authorization_servers: [base],
      scopes_supported: ALL_SCOPES,
      bearer_methods_supported: ['header'],
    };
  }

  isRedirectUriAllowed(uri: string): boolean {
    if (typeof uri !== 'string' || uri.length === 0 || uri.length > 2048) {
      return false;
    }

    // Block path-traversal, backslash confusion, and encoded dot/slash smuggling.
    if (
      uri.includes('..') ||
      uri.includes('\\') ||
      /%2e|%2f|%5c/i.test(uri)
    ) {
      return false;
    }

    let parsed: URL;
    try {
      parsed = new URL(uri);
    } catch {
      return false;
    }

    // Never permit embedded credentials, query parameters, or URL fragments (including bare ? / #) in redirect URIs.
    if (
      uri.includes('?') ||
      uri.includes('#') ||
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.search !== '' ||
      parsed.hash !== ''
    ) {
      return false;
    }

    // Explicit opt-in gate for approved development callbacks (exact string match only).
    if (this.config.oauthEnableDevCallbacks) {
      if (this.config.oauthDevRedirectUris.some((allowed) => uri === allowed)) {
        return true;
      }
    }

    // Narrowly scoped exception for ChatGPT Desktop dynamic loopback callbacks:
    // http://(127.0.0.1|localhost|[::1]):{port}/callback/{opaque-token}
    if (isAllowedLoopbackCallbackUri(uri, parsed)) {
      return true;
    }

    // All standard redirect URIs must use HTTPS.
    if (parsed.protocol !== 'https:') {
      return false;
    }

    // Preferred exact-match HTTPS allowlist.
    if (this.config.oauthAllowedRedirectUris.some((allowed) => uri === allowed)) {
      return true;
    }

    // Legacy migration support for OAUTH_ALLOWED_REDIRECT_PREFIXES using strict
    // origin equality and path-segment boundaries (never raw startsWith).
    for (const prefix of this.config.oauthAllowedRedirectPrefixes) {
      let prefixUrl: URL;
      try {
        prefixUrl = new URL(prefix);
      } catch {
        continue;
      }
      if (prefixUrl.protocol !== 'https:') continue;
      if (parsed.origin !== prefixUrl.origin) continue;
      if (parsed.port !== prefixUrl.port) continue;

      if (parsed.pathname === prefixUrl.pathname) {
        return true;
      }
      const boundaryPrefix = prefixUrl.pathname.endsWith('/')
        ? prefixUrl.pathname
        : `${prefixUrl.pathname}/`;
      if (parsed.pathname.startsWith(boundaryPrefix)) {
        return true;
      }
    }

    return false;
  }

  describeRedirectUriForDiagnostic(
    uri: string,
    allowed = this.isRedirectUriAllowed(uri),
  ): RedirectUriDiagnostic {
    let parsed: URL;
    try {
      parsed = new URL(uri);
    } catch {
      return {
        protocol: 'other',
        hostClass: 'other',
        hasPort: false,
        pathClass: 'invalid_url',
        hasQuery: false,
        hasFragment: false,
        hasCredentials: false,
        allowed,
      };
    }

    const protocol: RedirectUriDiagnostic['protocol'] =
      parsed.protocol === 'https:'
        ? 'https'
        : parsed.protocol === 'http:'
          ? 'http'
          : 'other';

    const host = parsed.hostname.toLowerCase();
    const hostClass: RedirectUriDiagnostic['hostClass'] =
      host === 'chatgpt.com' || host.endsWith('.chatgpt.com')
        ? 'chatgpt'
        : host === 'chat.openai.com' || host.endsWith('.chat.openai.com')
          ? 'chat_openai'
          : host === 'localhost'
            ? 'localhost'
            : host === '127.0.0.1' || host === '::1' || host === '[::1]'
              ? 'loopback'
              : 'other';

    const pathname = parsed.pathname;
    let pathClass: RedirectUriDiagnostic['pathClass'] =
      pathname === '/' || pathname === ''
        ? 'root'
        : pathname === '/connector_platform_oauth_redirect'
          ? 'connector_platform_exact'
          : pathname.startsWith('/connector_platform_oauth_redirect/')
            ? 'connector_platform_subpath'
            : pathname === '/connector/oauth' || pathname.startsWith('/connector/oauth/')
              ? 'connector_oauth'
              : pathname.startsWith('/aip/')
                ? 'aip_subpath'
                : pathname === '/oauth/callback'
                  ? 'oauth_callback_exact'
                  : pathname.startsWith('/oauth/callback/')
                    ? 'oauth_callback_subpath'
                    : 'other';

    if (pathClass === 'other' && (hostClass === 'loopback' || hostClass === 'localhost')) {
      const segments = pathname.split('/').filter(Boolean);
      const lowerSegments = segments.map((s) => s.toLowerCase());
      if (pathname === '/callback') {
        pathClass = 'loopback_callback_exact';
      } else if (pathname === '/auth/callback') {
        pathClass = 'loopback_auth_callback_exact';
      } else if (
        lowerSegments.some(
          (s) => s === 'callback' || s.endsWith('-callback') || s.endsWith('_callback'),
        )
      ) {
        pathClass = 'loopback_callback_other';
      } else if (lowerSegments.some((s) => s === 'oauth' || s === 'oauth2')) {
        pathClass = 'loopback_oauth';
      } else if (segments.length === 1) {
        pathClass = 'loopback_single_segment';
      } else if (segments.length > 1) {
        pathClass = 'loopback_multi_segment';
      }
    }

    return {
      protocol,
      hostClass,
      hasPort: parsed.port !== '',
      pathClass,
      hasQuery: parsed.search !== '',
      hasFragment: parsed.hash !== '',
      hasCredentials: parsed.username !== '' || parsed.password !== '',
      allowed,
    };
  }

  /**
   * Temporary local-only diagnostic to inspect the exact parsed pathname of a
   * rejected loopback HTTP redirect_uri. Always returns null in production or
   * when any strict safety condition fails.
   */
  describeLocalLoopbackDiagnostic(
    uri: string,
    index: number,
    redirectUriCount: number,
  ): LocalLoopbackDiagnostic | null {
    if (this.config.nodeEnv === 'production' || this.config.oauthDiagnoseLoopbackCallback !== true) {
      return null;
    }
    if (uri.includes('?') || uri.includes('#')) {
      return null;
    }

    let parsed: URL;
    try {
      parsed = new URL(uri);
    } catch {
      return null;
    }

    if (parsed.protocol !== 'http:') {
      return null;
    }
    if (
      parsed.search !== '' ||
      parsed.hash !== '' ||
      parsed.username !== '' ||
      parsed.password !== ''
    ) {
      return null;
    }

    const host = parsed.hostname.toLowerCase();
    const hostClass: LocalLoopbackDiagnostic['hostClass'] | null =
      host === 'localhost'
        ? 'localhost'
        : host === '127.0.0.1' || host === '::1' || host === '[::1]'
          ? 'loopback'
          : null;
    if (!hostClass) {
      return null;
    }

    return {
      index,
      redirectUriCount,
      hostClass,
      pathname: parsed.pathname,
      hasPort: parsed.port !== '',
    };
  }

  async registerDynamicClient(input: {
    client_name?: string;
    redirect_uris: string[];
    token_endpoint_auth_method?: 'none' | 'client_secret_post';
  }): Promise<{
    client_id: string;
    client_secret?: string;
    client_name: string;
    redirect_uris: string[];
    token_endpoint_auth_method: 'none' | 'client_secret_post';
  }> {
    await this.ensureSeeded();
    if (!this.config.oauthEnableDcr) {
      throw new OAuthError('invalid_request', 'Dynamic client registration is disabled.', 403);
    }
    const existingCount = await this.store.countClients();
    if (existingCount >= this.config.oauthMaxClients) {
      throw new OAuthError(
        'temporarily_unavailable',
        'Maximum dynamic client registration limit reached.',
        429,
      );
    }
    if (input.redirect_uris.length === 0) {
      throw new OAuthError('invalid_redirect_uri', 'At least one redirect_uri is required.');
    }
    for (let index = 0; index < input.redirect_uris.length; index += 1) {
      const uri = input.redirect_uris[index]!;
      if (!this.isRedirectUriAllowed(uri)) {
        console.warn('OAuth dynamic client registration redirect_uri rejected', {
          index,
          diagnostic: this.describeRedirectUriForDiagnostic(uri, false),
        });
        const localDiagnostic = this.describeLocalLoopbackDiagnostic(
          uri,
          index,
          input.redirect_uris.length,
        );
        if (localDiagnostic) {
          console.warn(
            'TEMPORARY LOCAL OAuth loopback redirect_uri diagnostic',
            localDiagnostic,
          );
        }
        throw new OAuthError(
          'invalid_redirect_uri',
          'One or more redirect URIs are not permitted.',
        );
      }
    }

    const authMethod = input.token_endpoint_auth_method ?? 'none';
    const clientId = generateOpaqueToken('mcp_client');
    const rawSecret = authMethod === 'client_secret_post' ? generateOpaqueToken('mcp_secret') : null;

    const record: RegisteredClient = {
      clientId,
      clientSecretHash: rawSecret ? sha256Hex(rawSecret) : null,
      clientName: input.client_name?.trim() || 'ChatGPT',
      redirectUris: input.redirect_uris,
      createdAt: Date.now(),
    };
    await this.store.registerClient(record);

    return {
      client_id: clientId,
      ...(rawSecret ? { client_secret: rawSecret } : {}),
      client_name: record.clientName,
      redirect_uris: record.redirectUris,
      token_endpoint_auth_method: authMethod,
    };
  }

  parseScopes(scopeStr?: string): OAuthScope[] {
    if (!scopeStr || scopeStr.trim().length === 0) return [...MCP_DATA_SCOPES];
    const requested = scopeStr
      .split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const valid = requested.filter((s): s is OAuthScope =>
      (ALL_SCOPES as string[]).includes(s),
    );
    if (valid.length === 0) {
      throw new OAuthError('invalid_scope', 'Requested OAuth scopes are not supported.');
    }
    return Array.from(new Set(valid));
  }

  async validateAuthorizeRequest(params: {
    response_type: string;
    client_id: string;
    redirect_uri: string;
    state: string;
    code_challenge: string;
    code_challenge_method: string;
    scope?: string;
    resource?: string;
  }): Promise<{ client: RegisteredClient; scopes: OAuthScope[]; resource: string }> {
    await this.ensureSeeded();
    if (params.response_type !== 'code') {
      throw new OAuthError('unsupported_response_type', 'Only response_type=code is supported.');
    }
    if (params.code_challenge_method !== 'S256' || !params.code_challenge) {
      throw new OAuthError('invalid_request', 'PKCE S256 code_challenge is mandatory.');
    }
    if (!params.state || params.state.length < 8) {
      throw new OAuthError('invalid_request', 'A CSRF state parameter is required.');
    }

    const client = await this.store.getClient(params.client_id);
    if (!client) {
      throw new OAuthError('invalid_client', 'Unknown OAuth client_id.', 401);
    }

    const matchesRegistered = client.redirectUris.some(
      (allowed) => params.redirect_uri === allowed,
    );
    if (!matchesRegistered || !this.isRedirectUriAllowed(params.redirect_uri)) {
      throw new OAuthError('invalid_redirect_uri', 'redirect_uri is not allowed for this client.');
    }

    const resource = this.validateResource(params.resource);
    const scopes = this.parseScopes(params.scope);
    return { client, scopes, resource };
  }

  /**
   * Step 1 of the dedicated Google Sign-In experience: saves a durable pending
   * login session bound to an HttpOnly browser nonce cookie (no caller email/UID accepted).
   */
  async createPendingGoogleLogin(params: {
    clientId: string;
    clientName: string;
    redirectUri: string;
    clientState: string;
    codeChallenge: string;
    scopes: OAuthScope[];
    resource?: string;
  }): Promise<{ pendingState: string; browserNonce: string; clientName: string; scopes: OAuthScope[] }> {
    const googleState = crypto.randomBytes(32).toString('base64url');
    const browserNonce = crypto.randomBytes(32).toString('base64url');

    const resource = this.validateResource(params.resource);
    await this.store.savePendingLogin({
      nonceHash: sha256Hex(browserNonce),
      clientId: params.clientId,
      clientName: params.clientName,
      redirectUri: params.redirectUri,
      clientState: params.clientState,
      codeChallenge: params.codeChallenge,
      codeChallengeMethod: 'S256',
      scopes: params.scopes,
      resource,
      googleState,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    return {
      pendingState: googleState,
      browserNonce,
      clientName: params.clientName,
      scopes: params.scopes,
    };
  }

  private buildGoogleAuthorizeUrl(googleState: string): string {
    if (!this.config.googleOAuthClientId) {
      throw new OAuthError(
        'server_error',
        'GOOGLE_OAUTH_CLIENT_ID is not configured on the server.',
        500,
      );
    }

    const query = new URLSearchParams({
      client_id: this.config.googleOAuthClientId,
      redirect_uri: this.getGoogleCallbackUri(),
      response_type: 'code',
      scope: 'openid email profile',
      state: googleState,
      // Always let the user explicitly pick their MyPlan Google account
      // (which does not need to match the account used in ChatGPT).
      prompt: 'select_account',
    });

    return `https://accounts.google.com/o/oauth2/v2/auth?${query.toString()}`;
  }

  /**
   * Step 2: triggered when the user clicks "Continue with Google" on the
   * dedicated MyPlan Sign-In page. Verifies browser CSRF cookie binding before
   * redirecting to Google Sign-In.
   */
  async buildGoogleAuthorizeUrlForPending(
    googleState: string,
    cookieNonce: string,
  ): Promise<string> {
    const pending = await this.store.peekPendingLogin(googleState, cookieNonce);
    if (!pending) {
      throw new OAuthError(
        'invalid_request',
        'Your sign-in session expired or could not be verified. Please reconnect from ChatGPT.',
        400,
      );
    }
    return this.buildGoogleAuthorizeUrl(pending.googleState);
  }

  /** Convenience helper combining pending login creation + Google authorize URL generation. */
  async startGoogleAuthorization(params: {
    clientId: string;
    clientName?: string;
    redirectUri: string;
    clientState: string;
    codeChallenge: string;
    scopes: OAuthScope[];
    resource?: string;
  }): Promise<{ googleAuthorizeUrl: string; browserNonce: string; pendingState: string }> {
    const pending = await this.createPendingGoogleLogin({
      clientId: params.clientId,
      clientName: params.clientName ?? 'ChatGPT',
      redirectUri: params.redirectUri,
      clientState: params.clientState,
      codeChallenge: params.codeChallenge,
      scopes: params.scopes,
      resource: params.resource,
    });
    return {
      googleAuthorizeUrl: this.buildGoogleAuthorizeUrl(pending.pendingState),
      browserNonce: pending.browserNonce,
      pendingState: pending.pendingState,
    };
  }

  /**
   * Starts a Google Sign-In verification exclusively for reviewing a pending
   * high-impact confirmation. Reuses the already-registered `/oauth/google/callback`
   * redirect URI and forces account selection (`prompt=select_account`).
   */
  async startConfirmationGoogleVerification(
    confirmationTokenHash: string,
  ): Promise<{ googleAuthorizeUrl: string; browserNonce: string }> {
    const googleState = crypto.randomBytes(32).toString('base64url');
    const browserNonce = crypto.randomBytes(32).toString('base64url');

    await this.store.savePendingLogin({
      nonceHash: sha256Hex(browserNonce),
      purpose: 'confirmation_review',
      confirmationTokenHash,
      clientId: 'myplan-confirmation-review',
      clientName: 'MyPlan Confirmation',
      redirectUri: this.getGoogleCallbackUri(),
      clientState: googleState,
      codeChallenge: '',
      codeChallengeMethod: 'S256',
      scopes: [],
      googleState,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    return {
      googleAuthorizeUrl: this.buildGoogleAuthorizeUrl(googleState),
      browserNonce,
    };
  }

  async completeGoogleCallback(
    googleState: string,
    cookieNonce: string,
    googleCode: string,
  ): Promise<{
    kind: 'oauth_connect' | 'confirmation_review';
    redirectUrl?: string;
    firebaseUid?: string;
    confirmationTokenHash?: string;
  }> {
    const pending = await this.store.consumePendingLogin(googleState, cookieNonce);
    if (!pending) {
      throw new OAuthError(
        'invalid_request',
        'Invalid or expired OAuth state/nonce binding. Please retry.',
        400,
      );
    }
    if (!this.verifier) {
      throw new OAuthError('server_error', 'Identity verifier is not configured.', 500);
    }

    let identity;
    try {
      identity = await this.verifier.exchangeGoogleCodeAndResolveFirebaseUid(
        googleCode,
        this.getGoogleCallbackUri(),
      );
    } catch (err) {
      if (err instanceof IdentityVerificationError) {
        throw new OAuthError('access_denied', err.message, err.statusCode);
      }
      throw new OAuthError(
        'server_error',
        'Unable to verify your Google and MyPlan account at this time.',
        500,
      );
    }

    if (pending.purpose === 'confirmation_review') {
      if (!pending.confirmationTokenHash) {
        throw new OAuthError('invalid_request', 'Missing confirmation binding.', 400);
      }
      return {
        kind: 'confirmation_review',
        firebaseUid: identity.firebaseUid,
        confirmationTokenHash: pending.confirmationTokenHash,
      };
    }

    const rawCode = await this.issueAuthorizationCode({
      clientId: pending.clientId,
      redirectUri: pending.redirectUri,
      codeChallenge: pending.codeChallenge,
      scopes: pending.scopes,
      firebaseUid: identity.firebaseUid,
      email: identity.email,
      emailVerified: identity.emailVerified === true,
      displayName: identity.displayName,
      resource: pending.resource,
    });

    const target = new URL(pending.redirectUri);
    target.searchParams.set('code', rawCode);
    target.searchParams.set('state', pending.clientState);
    return { kind: 'oauth_connect', redirectUrl: target.toString() };
  }

  /** Issues a short-lived, single-use authorization code bound to PKCE challenge & Firebase UID. */
  async issueAuthorizationCode(input: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    scopes: OAuthScope[];
    firebaseUid: string;
    email: string;
    emailVerified?: boolean;
    displayName: string | null;
    resource?: string;
  }): Promise<string> {
    const rawCode = generateOpaqueToken('mcp_code');
    const resource = this.validateResource(input.resource);
    await this.store.saveAuthCode({
      codeHash: sha256Hex(rawCode),
      clientId: input.clientId,
      redirectUri: input.redirectUri,
      codeChallenge: input.codeChallenge,
      codeChallengeMethod: 'S256',
      scopes: input.scopes,
      firebaseUid: input.firebaseUid,
      email: input.email,
      emailVerified: input.emailVerified === true,
      displayName: input.displayName,
      resource,
      expiresAt: Date.now() + this.config.authCodeTtlSeconds * 1000,
      used: false,
    });
    return rawCode;
  }

  private async verifyClientCredentials(
    clientId: string,
    clientSecret?: string,
  ): Promise<RegisteredClient> {
    await this.ensureSeeded();
    const client = await this.store.getClient(clientId);
    if (!client) {
      throw new OAuthError('invalid_client', 'Unknown client_id.', 401, 'client_not_found');
    }
    if (client.clientSecretHash) {
      if (
        !clientSecret ||
        !timingSafeEqualHex(client.clientSecretHash, sha256Hex(clientSecret))
      ) {
        throw new OAuthError('invalid_client', 'Invalid client_secret.', 401, 'client_secret_invalid');
      }
    }
    return client;
  }

  private async mintTokenPair(input: {
    familyId: string;
    linkId: string;
    clientId: string;
    firebaseUid: string;
    email: string;
    emailVerified: boolean;
    displayName: string | null;
    scopes: OAuthScope[];
    resource: string;
  }): Promise<TokenPairResponse> {
    const now = Date.now();
    const rawAccess = generateOpaqueToken('mpa');
    const rawRefresh = generateOpaqueToken('mpr');

    await this.store.saveAccessToken({
      tokenId: crypto.randomUUID(),
      tokenHash: sha256Hex(rawAccess),
      familyId: input.familyId,
      linkId: input.linkId,
      clientId: input.clientId,
      firebaseUid: input.firebaseUid,
      email: input.email,
      emailVerified: input.emailVerified === true,
      displayName: input.displayName,
      scopes: input.scopes,
      resource: input.resource,
      expiresAt: now + this.config.accessTokenTtlSeconds * 1000,
      revoked: false,
    });

    await this.store.saveRefreshToken({
      tokenId: crypto.randomUUID(),
      tokenHash: sha256Hex(rawRefresh),
      familyId: input.familyId,
      linkId: input.linkId,
      clientId: input.clientId,
      firebaseUid: input.firebaseUid,
      email: input.email,
      emailVerified: input.emailVerified === true,
      displayName: input.displayName,
      scopes: input.scopes,
      resource: input.resource,
      expiresAt: now + this.config.refreshTokenTtlSeconds * 1000,
      rotated: false,
      revoked: false,
    });

    return {
      access_token: rawAccess,
      token_type: 'Bearer',
      expires_in: this.config.accessTokenTtlSeconds,
      refresh_token: rawRefresh,
      scope: input.scopes.join(' '),
    };
  }

  async exchangeAuthorizationCode(params: {
    code: string;
    client_id: string;
    client_secret?: string;
    redirect_uri: string;
    code_verifier: string;
    resource?: string;
  }): Promise<TokenPairResponse> {
    await this.verifyClientCredentials(params.client_id, params.client_secret);

    const record = await this.store.consumeAuthCode(params.code);
    if (!record) {
      throw new OAuthError(
        'invalid_grant',
        'Authorization code is invalid, used, or expired.',
        400,
        'auth_code_invalid',
      );
    }
    if (record.clientId !== params.client_id) {
      throw new OAuthError(
        'invalid_grant',
        'Authorization code was issued to a different client.',
        400,
        'auth_code_invalid',
      );
    }
    if (record.redirectUri !== params.redirect_uri) {
      throw new OAuthError(
        'invalid_grant',
        'redirect_uri does not match authorization request.',
        400,
        'auth_code_invalid',
      );
    }

    const expectedChallenge = computePkceS256Challenge(params.code_verifier);
    if (!timingSafeEqualHex(record.codeChallenge, expectedChallenge)) {
      throw new OAuthError(
        'invalid_grant',
        'PKCE code_verifier verification failed.',
        400,
        'pkce_failed',
      );
    }

    const boundResource = this.validateResource(record.resource);
    if (params.resource !== undefined && params.resource.trim().length > 0) {
      let requestedResource: string;
      try {
        requestedResource = this.validateResource(params.resource);
      } catch (err) {
        if (err instanceof OAuthError) {
          throw new OAuthError(err.oauthError, err.message, err.statusCode, 'resource_mismatch');
        }
        throw err;
      }
      if (requestedResource !== boundResource) {
        throw new OAuthError(
          'invalid_target',
          'Requested resource does not match authorization code resource.',
          400,
          'resource_mismatch',
        );
      }
    }

    const now = Date.now();
    const familyId = crypto.randomUUID();
    const linkId = record.linkId ?? `lnk_${crypto.randomUUID()}`;

    const accountLink: AccountLinkRecord = {
      linkId,
      familyId,
      clientId: record.clientId,
      firebaseUid: record.firebaseUid,
      email: record.email,
      emailVerified: record.emailVerified === true,
      displayName: record.displayName,
      scopes: [...record.scopes],
      resource: boundResource,
      createdAt: now,
      updatedAt: now,
      revoked: false,
    };
    await this.store.saveAccountLink(accountLink);

    return this.mintTokenPair({
      familyId,
      linkId,
      clientId: accountLink.clientId,
      firebaseUid: accountLink.firebaseUid,
      email: accountLink.email,
      emailVerified: accountLink.emailVerified === true,
      displayName: accountLink.displayName,
      scopes: accountLink.scopes,
      resource: boundResource,
    });
  }

  async rotateRefreshToken(
    params: {
      refresh_token: string;
      client_id: string;
      client_secret?: string;
      resource?: string;
    },
    options?: {
      now?: number;
      onOutcomeReason?: (reason: 'ok' | 'idempotent_retry') => void;
    },
  ): Promise<TokenPairResponse> {
    await this.verifyClientCredentials(params.client_id, params.client_secret);

    const now = options?.now ?? Date.now();
    const canonicalResource = this.getCanonicalResourceUri();

    let requestedResource: string | undefined;
    if (params.resource !== undefined && params.resource.trim().length > 0) {
      try {
        requestedResource = this.validateResource(params.resource);
      } catch (err) {
        if (err instanceof OAuthError) {
          throw new OAuthError(err.oauthError, err.message, err.statusCode, 'resource_mismatch');
        }
        throw err;
      }
    }

    // Preliminary read-only check before any external Firebase Auth network call.
    // Never mutates state or revokes any family for invalid client/resource requests.
    let existing;
    let preliminaryLink;
    try {
      existing = await this.store.getRefreshToken(params.refresh_token);
      if (!existing) {
        throw new OAuthError('invalid_grant', 'Invalid refresh token.', 400, 'refresh_token_not_found');
      }
      if (existing.clientId !== params.client_id) {
        throw new OAuthError(
          'invalid_grant',
          'Refresh token client mismatch.',
          401,
          'refresh_token_client_mismatch',
        );
      }
      preliminaryLink = await this.store.getAccountLink(existing.linkId);
    } catch (err) {
      if (err instanceof OAuthError) throw err;
      throw new OAuthError(
        'temporarily_unavailable',
        'Token refresh is temporarily unavailable. Please retry.',
        503,
        'unexpected_error',
      );
    }

    const preliminaryResource = existing.resource ?? preliminaryLink?.resource ?? canonicalResource;
    if (
      !preliminaryResource ||
      preliminaryResource !== canonicalResource ||
      (requestedResource !== undefined && requestedResource !== preliminaryResource)
    ) {
      throw new OAuthError(
        'invalid_target',
        'Requested resource does not match refresh token resource.',
        400,
        'resource_mismatch',
      );
    }

    // Verify linked Firebase user strictly OUTSIDE the Firestore transaction and ONLY
    // when the token is eligible for a fresh rotation (not already rotated/revoked/expired).
    let activeUserPatch:
      | { email: string; emailVerified: boolean; displayName: string | null }
      | undefined;
    if (
      this.verifier &&
      !existing.rotated &&
      !existing.revoked &&
      existing.expiresAt > now &&
      preliminaryLink &&
      !preliminaryLink.revoked &&
      preliminaryLink.firebaseUid === existing.firebaseUid
    ) {
      try {
        const activeUser = await this.verifier.assertFirebaseUserActive(preliminaryLink.firebaseUid);
        activeUserPatch = {
          email: activeUser.email || preliminaryLink.email,
          emailVerified:
            Boolean(preliminaryLink.emailVerified) && activeUser.emailVerified === true,
          displayName: activeUser.displayName ?? preliminaryLink.displayName,
        };
      } catch (err) {
        if (
          err instanceof IdentityVerificationError &&
          (err.code === 'user_not_found' || err.code === 'user_disabled')
        ) {
          await this.store.revokeAccountLink(preliminaryLink.linkId, err.code);
          throw new OAuthError('invalid_grant', err.message, 401, 'account_link_revoked');
        }
        throw new OAuthError(
          'temporarily_unavailable',
          'Unable to verify linked MyPlan account status. Please retry.',
          503,
          'firebase_check_failed',
        );
      }
    }

    // Pre-generate all identifiers, opaque tokens, hashes, and encrypted replacement payload
    // BEFORE entering the Firestore transaction so automatic retries stay pure and deterministic.
    const scopes = preliminaryLink ? [...preliminaryLink.scopes] : [...existing.scopes];
    const email = activeUserPatch?.email ?? preliminaryLink?.email ?? existing.email;
    const emailVerified =
      activeUserPatch?.emailVerified ??
      (preliminaryLink?.emailVerified === true || existing.emailVerified === true);
    const displayName =
      activeUserPatch?.displayName ?? preliminaryLink?.displayName ?? existing.displayName;

    const rawAccess = generateOpaqueToken('mpa');
    const rawRefresh = generateOpaqueToken('mpr');
    const replacementPair: TokenPairResponse = {
      access_token: rawAccess,
      token_type: 'Bearer',
      expires_in: this.config.accessTokenTtlSeconds,
      refresh_token: rawRefresh,
      scope: scopes.join(' '),
    };

    const encryptedReplacement = encryptReplacementTokenPair(
      replacementPair,
      {
        tokenHash: existing.tokenHash,
        familyId: existing.familyId,
        clientId: existing.clientId,
      },
      this.refreshEncryptionKey,
    );

    const newAccessRecord = {
      tokenId: crypto.randomUUID(),
      tokenHash: sha256Hex(rawAccess),
      familyId: existing.familyId,
      linkId: existing.linkId,
      clientId: existing.clientId,
      firebaseUid: existing.firebaseUid,
      email,
      emailVerified,
      displayName,
      scopes,
      resource: preliminaryResource,
      expiresAt: now + this.config.accessTokenTtlSeconds * 1000,
      revoked: false,
    };

    const newRefreshRecord = {
      tokenId: crypto.randomUUID(),
      tokenHash: sha256Hex(rawRefresh),
      familyId: existing.familyId,
      linkId: existing.linkId,
      clientId: existing.clientId,
      firebaseUid: existing.firebaseUid,
      email,
      emailVerified,
      displayName,
      scopes,
      resource: preliminaryResource,
      expiresAt: now + this.config.refreshTokenTtlSeconds * 1000,
      rotated: false,
      previousRefreshHash: existing.tokenHash,
      revoked: false,
    };

    let txResult;
    try {
      txResult = await this.store.rotateRefreshTokenAtomic({
        tokenHash: existing.tokenHash,
        clientId: params.client_id,
        now,
        canonicalResource,
        requestedResource,
        graceWindowMs: REFRESH_ROTATION_GRACE_MS,
        encryptedReplacement,
        newAccessRecord,
        newRefreshRecord,
        activeUserPatch,
      });
    } catch {
      throw new OAuthError(
        'temporarily_unavailable',
        'Token rotation is temporarily unavailable. Please retry.',
        503,
        'unexpected_error',
      );
    }

    switch (txResult.status) {
      case 'rotated':
        options?.onOutcomeReason?.('ok');
        return replacementPair;

      case 'idempotent_retry': {
        const decrypted = decryptReplacementTokenPair(
          txResult.encryptedReplacement,
          {
            tokenHash: txResult.tokenHash,
            familyId: txResult.familyId,
            clientId: txResult.clientId,
          },
          this.refreshEncryptionKey,
        );
        if (!decrypted) {
          throw new OAuthError(
            'temporarily_unavailable',
            'Unable to replay refresh token rotation. Please retry.',
            503,
            'unexpected_error',
          );
        }
        options?.onOutcomeReason?.('idempotent_retry');
        return decrypted;
      }

      case 'not_found':
        throw new OAuthError('invalid_grant', 'Invalid refresh token.', 400, 'refresh_token_not_found');

      case 'client_mismatch':
        throw new OAuthError(
          'invalid_grant',
          'Refresh token client mismatch.',
          401,
          'refresh_token_client_mismatch',
        );

      case 'resource_mismatch':
        throw new OAuthError(
          'invalid_target',
          'Requested resource does not match refresh token resource.',
          400,
          'resource_mismatch',
        );

      case 'expired':
        throw new OAuthError('invalid_grant', 'Refresh token has expired.', 400, 'refresh_token_expired');

      case 'revoked':
        throw new OAuthError(
          'invalid_grant',
          'Refresh token has been revoked.',
          401,
          'refresh_token_reuse',
        );

      case 'account_link_revoked':
        await this.store.revokeFamily(txResult.familyId, 'account_link_revoked').catch(() => {
          // Account link is already revoked; best-effort sweep.
        });
        throw new OAuthError(
          'invalid_grant',
          'Connection has been revoked.',
          401,
          'account_link_revoked',
        );

      case 'reuse_detected':
        await this.store.revokeFamily(txResult.familyId, 'refresh_token_reuse').catch(() => {
          // Account link revocation already committed atomically inside transaction.
        });
        throw new OAuthError(
          'invalid_grant',
          'Refresh token reuse detected. Token family has been revoked.',
          401,
          'refresh_token_reuse',
        );
    }
  }

  async revoke(rawToken: string): Promise<{ revoked: boolean }> {
    return { revoked: await this.store.revokeToken(rawToken, 'rfc7009_revoke') };
  }

  async revokeAllForUser(firebaseUid: string): Promise<number> {
    return this.store.revokeAllForUser(firebaseUid, 'user_revoke_all');
  }

  async validateAccessToken(
    rawToken: string,
    expectedResource?: string,
  ): Promise<AuthenticatedUser | null> {
    const record = await this.store.getAccessToken(rawToken);
    if (!record) return null;

    // Always resolve Firebase UID from the persisted, non-revoked server-side account link.
    const link = await this.store.getAccountLink(record.linkId);
    if (!link || link.revoked || link.firebaseUid !== record.firebaseUid) {
      return null;
    }

    // Strict RFC 8707 resource validation: reject missing or mismatched resource bindings.
    const requiredResource = expectedResource ?? this.getCanonicalResourceUri();
    const tokenResource = record.resource ?? link.resource;
    if (!tokenResource || tokenResource !== requiredResource) {
      return null;
    }

    return {
      firebaseUid: link.firebaseUid,
      email: link.email,
      emailVerified: link.emailVerified === true,
      displayName: link.displayName,
      scopes: record.scopes,
      clientId: record.clientId,
      tokenId: record.tokenId,
      familyId: record.familyId,
      linkId: link.linkId,
      resource: tokenResource,
    };
  }
}
