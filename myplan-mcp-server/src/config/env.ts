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
  OAUTH_ALLOWED_REDIRECT_PREFIXES: z
    .string()
    .default('https://chatgpt.com/connector_platform_oauth_redirect,https://chat.openai.com/aip/'),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
  REFRESH_TOKEN_TTL_SECONDS: z.coerce.number().int().min(3600).max(7776000).default(2592000),
  AUTH_CODE_TTL_SECONDS: z.coerce.number().int().min(30).max(600).default(120),
  CONFIRMATION_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(900).default(300),
  ALLOWED_CORS_ORIGINS: z.string().default('https://chatgpt.com,https://chat.openai.com'),
  TOKEN_SIGNING_SECRET: z.string().optional(),
  MYPLAN_SCHEMA_VERIFIED: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),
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
  oauthAllowedRedirectPrefixes: string[];
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  authCodeTtlSeconds: number;
  confirmationTokenTtlSeconds: number;
  allowedCorsOrigins: string[];
  tokenSigningSecret: string;
  schemaVerified: boolean;
}

function splitCsv(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const parsed = EnvSchema.parse({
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
    OAUTH_ALLOWED_REDIRECT_PREFIXES: env['OAUTH_ALLOWED_REDIRECT_PREFIXES'],
    ACCESS_TOKEN_TTL_SECONDS: env['ACCESS_TOKEN_TTL_SECONDS'],
    REFRESH_TOKEN_TTL_SECONDS: env['REFRESH_TOKEN_TTL_SECONDS'],
    AUTH_CODE_TTL_SECONDS: env['AUTH_CODE_TTL_SECONDS'],
    CONFIRMATION_TOKEN_TTL_SECONDS: env['CONFIRMATION_TOKEN_TTL_SECONDS'],
    ALLOWED_CORS_ORIGINS: env['ALLOWED_CORS_ORIGINS'],
    TOKEN_SIGNING_SECRET: env['TOKEN_SIGNING_SECRET'] || undefined,
    MYPLAN_SCHEMA_VERIFIED: env['MYPLAN_SCHEMA_VERIFIED'] ?? 'false',
  });

  const publicBaseUrl = (parsed.PUBLIC_BASE_URL ?? `http://localhost:${parsed.PORT}`).replace(
    /\/+$/,
    '',
  );

  // Enforce HTTPS for non-local public URLs in production.
  if (parsed.NODE_ENV === 'production' && !publicBaseUrl.startsWith('https://')) {
    throw new Error('PUBLIC_BASE_URL must use https:// in production.');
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
    oauthAllowedRedirectPrefixes: splitCsv(parsed.OAUTH_ALLOWED_REDIRECT_PREFIXES),
    accessTokenTtlSeconds: parsed.ACCESS_TOKEN_TTL_SECONDS,
    refreshTokenTtlSeconds: parsed.REFRESH_TOKEN_TTL_SECONDS,
    authCodeTtlSeconds: parsed.AUTH_CODE_TTL_SECONDS,
    confirmationTokenTtlSeconds: parsed.CONFIRMATION_TOKEN_TTL_SECONDS,
    allowedCorsOrigins: splitCsv(parsed.ALLOWED_CORS_ORIGINS),
    tokenSigningSecret,
    schemaVerified: parsed.MYPLAN_SCHEMA_VERIFIED,
  };
}
