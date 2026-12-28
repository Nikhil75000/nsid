import type { FastifyReply, FastifyRequest } from 'fastify';
import type { CacheAdapter } from '../cache/adapter.js';
import type { AppConfig } from '../config/env.js';
import { randomToken, timingSafeEqualStr } from '../crypto/encryption.js';
import type { MetricsRegistry } from './metrics.js';

export const CSRF_COOKIE_NAME = 'nsid_csrf';

export function getClientIp(req: FastifyRequest): string {
  return req.ip || '127.0.0.1';
}

export function applySecurityHeaders(
  req: FastifyRequest,
  reply: FastifyReply,
  config: AppConfig
): void {
  reply.header('X-Content-Type-Options', 'nosniff');
  reply.header('Referrer-Policy', 'no-referrer');
  reply.header('X-Frame-Options', 'DENY');
  reply.header(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
  );
  reply.header(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https: http:;"
  );
  if (config.nodeEnv === 'production' || config.issuerUrl.startsWith('https://')) {
    reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  if (req.url.startsWith('/oauth2/') || req.url.startsWith('/api/')) {
    if (
      !req.url.startsWith('/.well-known/') &&
      !req.url.startsWith('/oauth2/jwks.json')
    ) {
      reply.header('Cache-Control', 'no-store');
      reply.header('Pragma', 'no-cache');
    }
  }
}

export async function enforceRateLimit(
  cache: CacheAdapter,
  metrics: MetricsRegistry,
  reply: FastifyReply,
  bucket: string,
  identifier: string,
  limit: number,
  windowSec: number
): Promise<boolean> {
  const res = await cache.slidingWindowRateLimit(`${bucket}:${identifier}`, limit, windowSec);
  reply.header('RateLimit-Limit', String(res.limit));
  reply.header('RateLimit-Remaining', String(res.remaining));
  reply.header('RateLimit-Reset', String(res.resetAt));

  if (!res.allowed) {
    const retryAfter = Math.max(1, res.resetAt - Math.floor(Date.now() / 1000));
    reply.header('Retry-After', String(retryAfter));
    metrics.inc('nsid_rate_limit_blocked_total', { bucket });
    reply.code(429).send({
      error: 'too_many_requests',
      error_description: `Rate limit exceeded. Retry after ${retryAfter} seconds.`,
      retry_after: retryAfter,
    });
    return false;
  }
  return true;
}

export function ensureCsrfCookie(
  req: FastifyRequest,
  reply: FastifyReply,
  config: AppConfig
): string {
  const existing = req.cookies?.[CSRF_COOKIE_NAME];
  if (existing && existing.length >= 32) {
    return existing;
  }
  const token = randomToken(32);
  reply.setCookie(CSRF_COOKIE_NAME, token, {
    path: '/',
    httpOnly: false, // Readable by SPA to echo in X-CSRF-Token header (double-submit pattern)
    sameSite: 'lax',
    secure: config.issuerUrl.startsWith('https://'),
    maxAge: 60 * 60 * 24 * 7,
  });
  return token;
}

export function verifyCsrf(req: FastifyRequest, reply: FastifyReply): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return true;
  }
  const cookieToken = req.cookies?.[CSRF_COOKIE_NAME];
  const headerToken = req.headers['x-csrf-token'];
  if (
    typeof cookieToken !== 'string' ||
    typeof headerToken !== 'string' ||
    cookieToken.length < 32 ||
    !timingSafeEqualStr(cookieToken, headerToken)
  ) {
    reply.code(403).send({
      error: 'invalid_csrf_token',
      error_description: 'Missing or invalid CSRF protection token.',
    });
    return false;
  }
  return true;
}
