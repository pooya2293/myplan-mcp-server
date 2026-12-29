import 'dotenv/config';
import crypto from 'node:crypto';
import { z } from 'zod';

const EnvSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PUBLIC_BASE_URL: z.string().url().optional(),
  FIREBASE_PROJECT_ID: z.string().min(1).optional(),
  FIRESTORE_DATABASE_ID: z.string().min(1).optional(),
  GOOGLE_APPLICATION_CREDENTIALS: z.string().min(1).optional(),
  FIREBASE_SERVICE_ACCOUNT_JSON: z.string().min(1).optional(),
  GOOGLE_OAUTH_CLIENT_ID: z.string().min(1).optional(),
  GOOGLE_OAUTH_CLIENT_SECRET: z.string().min(1).optional(),
  OAUTH_ALLOWED_CLIENT_IDS: z.string().default(''),
  OAUTH_ENABLE_DCR: z
    .enum(['true', 'false'])
    .default('true')
    .transform((v) => v === 'true'),
  OAUTH_MAX_CLIENTS: z.coerce.number().int().min(1).max(10000).default(500),
  /** Preferred exact-match HTTPS redirect URI allowlist (comma-separated). */
  OAUTH_ALLOWED_REDIRECT_URIS: z.string().default(''),
  /** Legacy migration allowlist (strict same-origin + path-segment boundary matching). */
  OAUTH_ALLOWED_REDIRECT_PREFIXES: z
    .string()
    .default('https://chatgpt.com/connector_platform_oauth_redirect,https://chat.openai.com/aip/'),
  /** Explicit opt-in gate for approved development loopback callbacks (e.g., MCP Inspector). */
  OAUTH_ENABLE_DEV_CALLBACKS: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),
  /** Comma-separated exact development callback URIs permitted only when OAUTH_ENABLE_DEV_CALLBACKS=true. */
  OAUTH_DEV_REDIRECT_URIS: z.string().default('http://127.0.0.1:6274/oauth/callback'),
  /** Temporary local-only opt-in flag to log parsed pathname of rejected loopback http callbacks. */
  OAUTH_DIAGNOSE_LOOPBACK_CALLBACK: z
    .string()
    .default('false')
    .transform((v) => v === 'true'),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
  REFRESH_TOKEN_TTL_SECONDS: z.coerce.number().int().min(3600).max(7776000).default(2592000),
  AUTH_CODE_TTL_SECONDS: z.coerce.number().int().min(30).max(600).default(120),
  CONFIRMATION_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(900).default(300),
  IDEMPOTENCY_TTL_SECONDS: z.coerce.number().int().min(60).max(86400).default(3600),
  RATE_LIMIT_REGISTER_PER_HOUR: z.coerce.number().int().min(1).max(1000).default(20),
  RATE_LIMIT_AUTHORIZE_PER_MIN: z.coerce.number().int().min(1).max(1000).default(30),
  RATE_LIMIT_TOKEN_PER_MIN: z.coerce.number().int().min(1).max(2000).default(60),
  RATE_LIMIT_GOOGLE_PER_MIN: z.coerce.number().int().min(1).max(1000).default(20),
  ALLOWED_CORS_ORIGINS: z.string().default('https://chatgpt.com,https://chat.openai.com'),
  TOKEN_SIGNING_SECRET: z.string().optional(),
  MYPLAN_SCHEMA_VERIFIED: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),
  /** Optional single-line domain verification token served at GET /.well-known/openai-apps-challenge. */
  OPENAI_APPS_CHALLENGE_TOKEN: z.string().optional(),
});

export interface ServerConfig {
  port: number;
  nodeEnv: 'development' | 'production' | 'test';
  publicBaseUrl: string;
  firebaseProjectId?: string;
  firestoreDatabaseId?: string;
  googleApplicationCredentials?: string;
  firebaseServiceAccountJson?: string;
  googleOAuthClientId?: string;
  googleOAuthClientSecret?: string;
  oauthAllowedClientIds: string[];
  oauthEnableDcr: boolean;
  oauthMaxClients: number;
  oauthAllowedRedirectUris: string[];
  oauthAllowedRedirectPrefixes: string[];
  oauthEnableDevCallbacks: boolean;
  oauthDevRedirectUris: string[];
  oauthDiagnoseLoopbackCallback: boolean;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  authCodeTtlSeconds: number;
  confirmationTokenTtlSeconds: number;
  idempotencyTtlSeconds: number;
  rateLimitRegisterPerHour: number;
  rateLimitAuthorizePerMin: number;
  rateLimitTokenPerMin: number;
  rateLimitGooglePerMin: number;
  allowedCorsOrigins: string[];
  tokenSigningSecret: string;
  schemaVerified: boolean;
  openaiAppsChallengeToken?: string;
}

const CHALLENGE_TOKEN_PATTERN = /^[\x21-\x7E]{1,512}$/;

/**
 * Validates that an OpenAI Apps domain verification challenge token is a
 * single-line printable ASCII string with no whitespace or control characters.
 */
export function isValidOpenAiChallengeToken(value: string | undefined): value is string {
  return typeof value === 'string' && CHALLENGE_TOKEN_PATTERN.test(value);
}

export class EnvValidationError extends Error {
  constructor(public readonly issues: string[]) {
    super(`Invalid server configuration:\n- ${issues.join('\n- ')}`);
    this.name = 'EnvValidationError';
  }
}

function splitCsv(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function isLocalHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized === '[::1]' ||
    normalized === '0.0.0.0' ||
    normalized.endsWith('.local')
  );
}

function validateHttpsUrlList(
  varName: string,
  entries: string[],
  options: { requireOriginOnly?: boolean; allowWildcard?: boolean } = {},
): string[] {
  const issues: string[] = [];
  for (const entry of entries) {
    if (entry === '*') {
      issues.push(`${varName} must not contain wildcard "*".`);
      continue;
    }
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      issues.push(`${varName} contains an invalid URL entry.`);
      continue;
    }
    if (parsed.protocol !== 'https:') {
      issues.push(`${varName} entries must use https:// in production.`);
    }
    if (parsed.username || parsed.password) {
      issues.push(`${varName} entries must not contain embedded credentials.`);
    }
    if (parsed.search || parsed.hash) {
      issues.push(`${varName} entries must not contain query strings or fragments.`);
    }
    if (options.requireOriginOnly && (parsed.pathname !== '/' && parsed.pathname !== '')) {
      issues.push(`${varName} entries must be origins only (no path segment).`);
    }
  }
  return issues;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const zodResult = EnvSchema.safeParse({
    PORT: env['PORT'],
    NODE_ENV: env['NODE_ENV'],
    PUBLIC_BASE_URL: env['PUBLIC_BASE_URL'] || undefined,
    FIREBASE_PROJECT_ID: env['FIREBASE_PROJECT_ID'] || undefined,
    FIRESTORE_DATABASE_ID: env['FIRESTORE_DATABASE_ID'] || undefined,
    GOOGLE_APPLICATION_CREDENTIALS: env['GOOGLE_APPLICATION_CREDENTIALS'] || undefined,
    FIREBASE_SERVICE_ACCOUNT_JSON: env['FIREBASE_SERVICE_ACCOUNT_JSON'] || undefined,
    GOOGLE_OAUTH_CLIENT_ID: env['GOOGLE_OAUTH_CLIENT_ID'] || undefined,
    GOOGLE_OAUTH_CLIENT_SECRET: env['GOOGLE_OAUTH_CLIENT_SECRET'] || undefined,
    OAUTH_ALLOWED_CLIENT_IDS: env['OAUTH_ALLOWED_CLIENT_IDS'] ?? '',
    OAUTH_ENABLE_DCR: env['OAUTH_ENABLE_DCR'] ?? 'true',
    OAUTH_MAX_CLIENTS: env['OAUTH_MAX_CLIENTS'],
    OAUTH_ALLOWED_REDIRECT_URIS: env['OAUTH_ALLOWED_REDIRECT_URIS'] ?? '',
    OAUTH_ALLOWED_REDIRECT_PREFIXES: env['OAUTH_ALLOWED_REDIRECT_PREFIXES'],
    OAUTH_ENABLE_DEV_CALLBACKS: env['OAUTH_ENABLE_DEV_CALLBACKS'] ?? 'false',
    OAUTH_DEV_REDIRECT_URIS: env['OAUTH_DEV_REDIRECT_URIS'],
    OAUTH_DIAGNOSE_LOOPBACK_CALLBACK: env['OAUTH_DIAGNOSE_LOOPBACK_CALLBACK'] ?? 'false',
    ACCESS_TOKEN_TTL_SECONDS: env['ACCESS_TOKEN_TTL_SECONDS'],
    REFRESH_TOKEN_TTL_SECONDS: env['REFRESH_TOKEN_TTL_SECONDS'],
    AUTH_CODE_TTL_SECONDS: env['AUTH_CODE_TTL_SECONDS'],
    CONFIRMATION_TOKEN_TTL_SECONDS: env['CONFIRMATION_TOKEN_TTL_SECONDS'],
    IDEMPOTENCY_TTL_SECONDS: env['IDEMPOTENCY_TTL_SECONDS'],
    RATE_LIMIT_REGISTER_PER_HOUR: env['RATE_LIMIT_REGISTER_PER_HOUR'],
    RATE_LIMIT_AUTHORIZE_PER_MIN: env['RATE_LIMIT_AUTHORIZE_PER_MIN'],
    RATE_LIMIT_TOKEN_PER_MIN: env['RATE_LIMIT_TOKEN_PER_MIN'],
    RATE_LIMIT_GOOGLE_PER_MIN: env['RATE_LIMIT_GOOGLE_PER_MIN'],
    ALLOWED_CORS_ORIGINS: env['ALLOWED_CORS_ORIGINS'],
    TOKEN_SIGNING_SECRET: env['TOKEN_SIGNING_SECRET'] || undefined,
    MYPLAN_SCHEMA_VERIFIED: env['MYPLAN_SCHEMA_VERIFIED'] ?? 'false',
    OPENAI_APPS_CHALLENGE_TOKEN:
      env['OPENAI_APPS_CHALLENGE_TOKEN'] === undefined || env['OPENAI_APPS_CHALLENGE_TOKEN'] === ''
        ? undefined
        : env['OPENAI_APPS_CHALLENGE_TOKEN'],
  });

  if (!zodResult.success) {
    // Emit field names and rule descriptions only — never raw secret values.
    const issues = zodResult.error.issues.map((issue) => {
      const key = issue.path.join('.') || 'env';
      return `${key}: ${issue.message}`;
    });
    throw new EnvValidationError(issues);
  }

  const parsed = zodResult.data;
  const isProduction = parsed.NODE_ENV === 'production';
  const issues: string[] = [];

  const oauthAllowedRedirectUris = splitCsv(parsed.OAUTH_ALLOWED_REDIRECT_URIS);
  const oauthAllowedRedirectPrefixes = splitCsv(parsed.OAUTH_ALLOWED_REDIRECT_PREFIXES);
  const oauthDevRedirectUris = splitCsv(parsed.OAUTH_DEV_REDIRECT_URIS);
  const allowedCorsOrigins = splitCsv(parsed.ALLOWED_CORS_ORIGINS);

  // Never permit wildcard CORS with Bearer authentication in any environment.
  if (allowedCorsOrigins.includes('*')) {
    issues.push('ALLOWED_CORS_ORIGINS must not contain wildcard "*".');
  }

  // Validate optional OpenAI domain-verification challenge token without printing its value.
  if (
    parsed.OPENAI_APPS_CHALLENGE_TOKEN !== undefined &&
    !isValidOpenAiChallengeToken(parsed.OPENAI_APPS_CHALLENGE_TOKEN)
  ) {
    issues.push(
      'OPENAI_APPS_CHALLENGE_TOKEN must be a single-line non-whitespace printable ASCII token (max 512 chars).',
    );
  }

  // Validate inline service account JSON structure without printing contents.
  if (parsed.FIREBASE_SERVICE_ACCOUNT_JSON) {
    try {
      const candidate: unknown = JSON.parse(parsed.FIREBASE_SERVICE_ACCOUNT_JSON);
      if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
        issues.push('FIREBASE_SERVICE_ACCOUNT_JSON must be a valid JSON object.');
      }
    } catch {
      issues.push('FIREBASE_SERVICE_ACCOUNT_JSON must contain valid JSON.');
    }
  }

  let publicBaseUrl = '';
  if (isProduction) {
    if (!parsed.PUBLIC_BASE_URL) {
      issues.push('PUBLIC_BASE_URL is required in production.');
    } else {
      try {
        const parsedBase = new URL(parsed.PUBLIC_BASE_URL);
        if (parsedBase.protocol !== 'https:') {
          issues.push('PUBLIC_BASE_URL must use https:// in production.');
        }
        if (parsedBase.username || parsedBase.password) {
          issues.push('PUBLIC_BASE_URL must not contain embedded credentials.');
        }
        if (parsedBase.search || parsedBase.hash) {
          issues.push('PUBLIC_BASE_URL must not contain query strings or fragments.');
        }
        if (isLocalHostname(parsedBase.hostname)) {
          issues.push('PUBLIC_BASE_URL must not target localhost or loopback addresses in production.');
        }
        publicBaseUrl = parsed.PUBLIC_BASE_URL.replace(/\/+$/, '');
      } catch {
        issues.push('PUBLIC_BASE_URL must be a valid absolute HTTPS URL.');
      }
    }

    if (!parsed.FIREBASE_PROJECT_ID) {
      issues.push('FIREBASE_PROJECT_ID is required in production.');
    }

    if (!parsed.FIRESTORE_DATABASE_ID) {
      issues.push('FIRESTORE_DATABASE_ID must be explicitly configured in production.');
    } else if (parsed.FIRESTORE_DATABASE_ID === '(default)') {
      issues.push('FIRESTORE_DATABASE_ID must target the named MyPlan database, never "(default)".');
    }

    if (!parsed.GOOGLE_OAUTH_CLIENT_ID) {
      issues.push('GOOGLE_OAUTH_CLIENT_ID is required in production.');
    }

    if (!parsed.GOOGLE_OAUTH_CLIENT_SECRET) {
      issues.push('GOOGLE_OAUTH_CLIENT_SECRET is required in production.');
    }

    if (!parsed.TOKEN_SIGNING_SECRET || parsed.TOKEN_SIGNING_SECRET.length < 32) {
      issues.push('TOKEN_SIGNING_SECRET is required in production and must be at least 32 characters.');
    }

    if (parsed.OAUTH_ENABLE_DEV_CALLBACKS) {
      issues.push('OAUTH_ENABLE_DEV_CALLBACKS must be false in production.');
    }

    if (parsed.OAUTH_DIAGNOSE_LOOPBACK_CALLBACK) {
      issues.push('OAUTH_DIAGNOSE_LOOPBACK_CALLBACK must be false in production.');
    }

    if (oauthAllowedRedirectUris.length === 0 && oauthAllowedRedirectPrefixes.length === 0) {
      issues.push(
        'At least one HTTPS redirect allowlist entry must be configured via OAUTH_ALLOWED_REDIRECT_URIS (or transitional OAUTH_ALLOWED_REDIRECT_PREFIXES).',
      );
    }

    issues.push(
      ...validateHttpsUrlList('OAUTH_ALLOWED_REDIRECT_URIS', oauthAllowedRedirectUris),
      ...validateHttpsUrlList('OAUTH_ALLOWED_REDIRECT_PREFIXES', oauthAllowedRedirectPrefixes),
      ...validateHttpsUrlList('ALLOWED_CORS_ORIGINS', allowedCorsOrigins, {
        requireOriginOnly: true,
      }),
    );
  } else {
    publicBaseUrl = (parsed.PUBLIC_BASE_URL ?? `http://localhost:${parsed.PORT}`).replace(
      /\/+$/,
      '',
    );
  }

  if (issues.length > 0) {
    throw new EnvValidationError(issues);
  }

  const tokenSigningSecret =
    parsed.TOKEN_SIGNING_SECRET && parsed.TOKEN_SIGNING_SECRET.length >= 32
      ? parsed.TOKEN_SIGNING_SECRET
      : crypto.randomBytes(32).toString('hex');

  return {
    port: parsed.PORT,
    nodeEnv: parsed.NODE_ENV,
    publicBaseUrl,
    firebaseProjectId: parsed.FIREBASE_PROJECT_ID,
    firestoreDatabaseId: parsed.FIRESTORE_DATABASE_ID,
    googleApplicationCredentials: parsed.GOOGLE_APPLICATION_CREDENTIALS,
    firebaseServiceAccountJson: parsed.FIREBASE_SERVICE_ACCOUNT_JSON,
    googleOAuthClientId: parsed.GOOGLE_OAUTH_CLIENT_ID,
    googleOAuthClientSecret: parsed.GOOGLE_OAUTH_CLIENT_SECRET,
    oauthAllowedClientIds: splitCsv(parsed.OAUTH_ALLOWED_CLIENT_IDS),
    oauthEnableDcr: parsed.OAUTH_ENABLE_DCR,
    oauthMaxClients: parsed.OAUTH_MAX_CLIENTS,
    oauthAllowedRedirectUris,
    oauthAllowedRedirectPrefixes,
    oauthEnableDevCallbacks: parsed.OAUTH_ENABLE_DEV_CALLBACKS,
    oauthDevRedirectUris,
    oauthDiagnoseLoopbackCallback: parsed.OAUTH_DIAGNOSE_LOOPBACK_CALLBACK,
    accessTokenTtlSeconds: parsed.ACCESS_TOKEN_TTL_SECONDS,
    refreshTokenTtlSeconds: parsed.REFRESH_TOKEN_TTL_SECONDS,
    authCodeTtlSeconds: parsed.AUTH_CODE_TTL_SECONDS,
    confirmationTokenTtlSeconds: parsed.CONFIRMATION_TOKEN_TTL_SECONDS,
    idempotencyTtlSeconds: parsed.IDEMPOTENCY_TTL_SECONDS,
    rateLimitRegisterPerHour: parsed.RATE_LIMIT_REGISTER_PER_HOUR,
    rateLimitAuthorizePerMin: parsed.RATE_LIMIT_AUTHORIZE_PER_MIN,
    rateLimitTokenPerMin: parsed.RATE_LIMIT_TOKEN_PER_MIN,
    rateLimitGooglePerMin: parsed.RATE_LIMIT_GOOGLE_PER_MIN,
    allowedCorsOrigins,
    tokenSigningSecret,
    schemaVerified: parsed.MYPLAN_SCHEMA_VERIFIED,
    openaiAppsChallengeToken: parsed.OPENAI_APPS_CHALLENGE_TOKEN,
  };
}
