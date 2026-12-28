import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import { z } from 'zod';

// Load .env from workspace root or current package directory
const cwd = process.cwd();
const rootEnvPath = path.resolve(cwd, '../../.env');
const localEnvPath = path.resolve(cwd, '.env');
if (fs.existsSync(localEnvPath)) {
  dotenv.config({ path: localEnvPath });
} else if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

const boolFromEnv = (defaultValue: boolean) =>
  z
    .union([z.boolean(), z.string()])
    .optional()
    .transform((v) => {
      if (v === undefined || v === '') return defaultValue;
      if (typeof v === 'boolean') return v;
      return ['1', 'true', 'yes', 'on'].includes(v.toLowerCase());
    });

const intFromEnv = (defaultValue: number, min = 1) =>
  z
    .union([z.number(), z.string()])
    .optional()
    .transform((v) => {
      if (v === undefined || v === '') return defaultValue;
      const parsed = Number(v);
      return Number.isFinite(parsed) && parsed >= min ? Math.floor(parsed) : defaultValue;
    });

const envSchema = z.object({
  PROVIDER_NAME: z.string().min(1).max(64).default('NSID'),
  PROVIDER_TAGLINE: z.string().max(160).default('Universal Identity & OpenID Connect Provider'),
  ISSUER_URL: z.string().url().default('http://localhost:4000'),
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: intFromEnv(4000, 1),
  HOST: z.string().default('0.0.0.0'),
  INSTANCE_ID: z.string().default(`nsid-${crypto.randomBytes(3).toString('hex')}`),
  TRUST_PROXY: boolFromEnv(false),

  MASTER_ENCRYPTION_KEY: z.string().optional(),
  COOKIE_SECRET: z.string().optional(),
  DEFAULT_SIGNING_ALG: z.enum(['RS256', 'ES256']).default('RS256'),
  KEY_ROTATION_GRACE_SECONDS: intFromEnv(86400, 60),
  CLOCK_SKEW_SECONDS: intFromEnv(30, 0),

  DB_DRIVER: z.enum(['sqlite', 'postgres']).default('sqlite'),
  SQLITE_PATH: z.string().default('./data/nsid.sqlite'),
  DATABASE_URL: z.string().optional(),

  CACHE_DRIVER: z.enum(['memory', 'redis']).default('memory'),
  REDIS_URL: z.string().optional(),

  ALLOW_REGISTRATION: boolFromEnv(true),
  ALLOW_SELF_SERVICE_DEVELOPERS: boolFromEnv(true),
  ALLOW_DYNAMIC_CLIENT_REGISTRATION: boolFromEnv(false),
  REQUIRE_EMAIL_VERIFICATION_FOR_OIDC: boolFromEnv(false),
  REQUIRE_HTTPS_REDIRECT_URIS: boolFromEnv(false),

  RATE_LIMIT_GLOBAL_MAX: intFromEnv(120, 1),
  RATE_LIMIT_GLOBAL_WINDOW_SEC: intFromEnv(60, 1),
  RATE_LIMIT_LOGIN_MAX: intFromEnv(10, 1),
  RATE_LIMIT_LOGIN_WINDOW_SEC: intFromEnv(900, 1),
  RATE_LIMIT_TOKEN_MAX: intFromEnv(60, 1),
  RATE_LIMIT_TOKEN_WINDOW_SEC: intFromEnv(60, 1),
  ACCOUNT_LOCKOUT_THRESHOLD: intFromEnv(5, 1),
  ACCOUNT_LOCKOUT_MINUTES: intFromEnv(15, 1),

  SMTP_HOST: z.string().optional(),
  SMTP_PORT: intFromEnv(587, 1),
  SMTP_SECURE: boolFromEnv(false),
  SMTP_USER: z.string().optional(),
  SMTP_PASS: z.string().optional(),
  SMTP_FROM: z.string().default('NSID Identity <noreply@localhost>'),

  BOOTSTRAP_ADMIN_EMAIL: z.string().email().default('admin@nsid.local'),
  BOOTSTRAP_ADMIN_PASSWORD: z.string().min(8).default('Admin@NSID2026!'),
  BOOTSTRAP_ADMIN_NAME: z.string().default('NSID Administrator'),
  BOOTSTRAP_DEMO_CLIENT: boolFromEnv(true),
  DEMO_CLIENT_ORIGIN: z.string().url().default('http://localhost:4100'),
});

export interface AppConfig {
  providerName: string;
  providerTagline: string;
  issuerUrl: string;
  nodeEnv: 'development' | 'test' | 'production';
  port: number;
  host: string;
  instanceId: string;
  trustProxy: boolean;
  masterEncryptionKey: Buffer;
  cookieSecret: string;
  defaultSigningAlg: 'RS256' | 'ES256';
  keyRotationGraceSeconds: number;
  clockSkewSeconds: number;
  dbDriver: 'sqlite' | 'postgres';
  sqlitePath: string;
  databaseUrl?: string;
  cacheDriver: 'memory' | 'redis';
  redisUrl?: string;
  allowRegistration: boolean;
  allowSelfServiceDevelopers: boolean;
  allowDynamicClientRegistration: boolean;
  requireEmailVerificationForOidc: boolean;
  requireHttpsRedirectUris: boolean;
  rateLimitGlobalMax: number;
  rateLimitGlobalWindowSec: number;
  rateLimitLoginMax: number;
  rateLimitLoginWindowSec: number;
  rateLimitTokenMax: number;
  rateLimitTokenWindowSec: number;
  accountLockoutThreshold: number;
  accountLockoutMinutes: number;
  smtp?: {
    host: string;
    port: number;
    secure: boolean;
    user?: string;
    pass?: string;
    from: string;
  };
  smtpFrom: string;
  bootstrapAdminEmail: string;
  bootstrapAdminPassword: string;
  bootstrapAdminName: string;
  bootstrapDemoClient: boolean;
  demoClientOrigin: string;
}

function resolveMasterKey(rawKey: string | undefined, nodeEnv: string, sqlitePath: string): Buffer {
  if (rawKey && rawKey.trim().length >= 32) {
    // Normalize any user-supplied passphrase or hex string into a 32-byte key via SHA-256
    if (/^[0-9a-fA-F]{64}$/.test(rawKey.trim())) {
      return Buffer.from(rawKey.trim(), 'hex');
    }
    return crypto.createHash('sha256').update(rawKey.trim()).digest();
  }

  if (nodeEnv === 'production') {
    throw new Error(
      'MASTER_ENCRYPTION_KEY (minimum 32 characters or 64 hex chars) is required in production mode.'
    );
  }

  if (nodeEnv === 'test' || sqlitePath === ':memory:') {
    return crypto.createHash('sha256').update('nsid-test-master-key-do-not-use-in-prod').digest();
  }

  // Persist a locally generated development key next to the SQLite file so restarts keep decrypting keys
  const keyDir = path.dirname(path.resolve(sqlitePath));
  fs.mkdirSync(keyDir, { recursive: true });
  const keyFile = path.join(keyDir, '.dev-master-key');
  if (fs.existsSync(keyFile)) {
    const existing = fs.readFileSync(keyFile, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(existing)) {
      return Buffer.from(existing, 'hex');
    }
  }
  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, generated.toString('hex'), { mode: 0o600 });
  return generated;
}

export function loadConfig(overrides: Record<string, string | undefined> = {}): AppConfig {
  const merged = { ...process.env, ...overrides };
  const parsed = envSchema.parse(merged);

  const issuerUrl = parsed.ISSUER_URL.replace(/\/+$/, '');
  const masterEncryptionKey = resolveMasterKey(
    parsed.MASTER_ENCRYPTION_KEY,
    parsed.NODE_ENV,
    parsed.SQLITE_PATH
  );
  const cookieSecret =
    parsed.COOKIE_SECRET && parsed.COOKIE_SECRET.length >= 16
      ? parsed.COOKIE_SECRET
      : crypto
          .createHmac('sha256', masterEncryptionKey)
          .update('nsid-cookie-signing-key-v1')
          .digest('hex');

  return {
    providerName: parsed.PROVIDER_NAME,
    providerTagline: parsed.PROVIDER_TAGLINE,
    issuerUrl,
    nodeEnv: parsed.NODE_ENV,
    port: parsed.PORT,
    host: parsed.HOST,
    instanceId: parsed.INSTANCE_ID,
    trustProxy: parsed.TRUST_PROXY,
    masterEncryptionKey,
    cookieSecret,
    defaultSigningAlg: parsed.DEFAULT_SIGNING_ALG,
    keyRotationGraceSeconds: parsed.KEY_ROTATION_GRACE_SECONDS,
    clockSkewSeconds: parsed.CLOCK_SKEW_SECONDS,
    dbDriver: parsed.DB_DRIVER,
    sqlitePath: parsed.SQLITE_PATH,
    databaseUrl: parsed.DATABASE_URL,
    cacheDriver: parsed.CACHE_DRIVER,
    redisUrl: parsed.REDIS_URL,
    allowRegistration: parsed.ALLOW_REGISTRATION,
    allowSelfServiceDevelopers: parsed.ALLOW_SELF_SERVICE_DEVELOPERS,
    allowDynamicClientRegistration: parsed.ALLOW_DYNAMIC_CLIENT_REGISTRATION,
    requireEmailVerificationForOidc: parsed.REQUIRE_EMAIL_VERIFICATION_FOR_OIDC,
    requireHttpsRedirectUris: parsed.REQUIRE_HTTPS_REDIRECT_URIS,
    rateLimitGlobalMax: parsed.RATE_LIMIT_GLOBAL_MAX,
    rateLimitGlobalWindowSec: parsed.RATE_LIMIT_GLOBAL_WINDOW_SEC,
    rateLimitLoginMax: parsed.RATE_LIMIT_LOGIN_MAX,
    rateLimitLoginWindowSec: parsed.RATE_LIMIT_LOGIN_WINDOW_SEC,
    rateLimitTokenMax: parsed.RATE_LIMIT_TOKEN_MAX,
    rateLimitTokenWindowSec: parsed.RATE_LIMIT_TOKEN_WINDOW_SEC,
    accountLockoutThreshold: parsed.ACCOUNT_LOCKOUT_THRESHOLD,
    accountLockoutMinutes: parsed.ACCOUNT_LOCKOUT_MINUTES,
    smtp: parsed.SMTP_HOST
      ? {
          host: parsed.SMTP_HOST,
          port: parsed.SMTP_PORT,
          secure: parsed.SMTP_SECURE,
          user: parsed.SMTP_USER,
          pass: parsed.SMTP_PASS,
          from: parsed.SMTP_FROM,
        }
      : undefined,
    smtpFrom: parsed.SMTP_FROM,
    bootstrapAdminEmail: parsed.BOOTSTRAP_ADMIN_EMAIL.toLowerCase(),
    bootstrapAdminPassword: parsed.BOOTSTRAP_ADMIN_PASSWORD,
    bootstrapAdminName: parsed.BOOTSTRAP_ADMIN_NAME,
    bootstrapDemoClient: parsed.BOOTSTRAP_DEMO_CLIENT,
    demoClientOrigin: parsed.DEMO_CLIENT_ORIGIN.replace(/\/+$/, ''),
  };
}
