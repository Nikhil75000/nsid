import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fastifyCookie from '@fastify/cookie';
import fastifyCors from '@fastify/cors';
import fastifyFormbody from '@fastify/formbody';
import fastifyStatic from '@fastify/static';
import Fastify, { type FastifyInstance } from 'fastify';
import { createCacheAdapter } from './cache/adapter.js';
import type { AppConfig } from './config/env.js';
import type { AppContext } from './context.js';
import { JwksManager } from './crypto/jwks.js';
import { createDbAdapter, runMigrations } from './db/index.js';
import { MetricsRegistry } from './middleware/metrics.js';
import { applySecurityHeaders, enforceRateLimit, getClientIp } from './middleware/security.js';
import { registerAccountRoutes } from './routes/account.js';
import { registerAdminRoutes } from './routes/admin.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerDeveloperRoutes } from './routes/developer.js';
import { registerHealthRoutes } from './routes/health.js';
import { registerOidcRoutes } from './routes/oidc.js';
import { AuditService } from './services/audit.js';
import { bootstrapSystem } from './services/bootstrap.js';
import { ClientService } from './services/clients.js';
import { MailerService } from './services/mailer.js';
import { OidcService } from './services/oidc.js';
import { SessionService } from './services/session.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface BuiltServer {
  app: FastifyInstance;
  ctx: AppContext;
  closeAll: () => Promise<void>;
}

export async function buildApp(config: AppConfig): Promise<BuiltServer> {
  const db = createDbAdapter(config);
  await runMigrations(db);

  const cache = createCacheAdapter(config);
  const metrics = new MetricsRegistry();
  const jwks = new JwksManager(db, config);
  const audit = new AuditService(db);
  const mailer = new MailerService(db, config);
  const sessions = new SessionService(db, config);
  const clients = new ClientService(db, config);
  const oidc = new OidcService(db, jwks, audit, config);

  const ctx: AppContext = {
    config,
    db,
    cache,
    jwks,
    metrics,
    audit,
    mailer,
    sessions,
    clients,
    oidc,
  };

  await bootstrapSystem(ctx);

  const app = Fastify({
    trustProxy: config.trustProxy,
    bodyLimit: 1_048_576, // 1MB cap
    logger:
      config.nodeEnv === 'test'
        ? false
        : {
            level: config.nodeEnv === 'production' ? 'info' : 'debug',
            redact: {
              paths: [
                'req.headers.authorization',
                'req.headers.cookie',
                '*.password',
                '*.newPassword',
                '*.currentPassword',
                '*.client_secret',
                '*.refresh_token',
                '*.access_token',
                '*.code',
              ],
              censor: '[REDACTED]',
            },
          },
  });

  await app.register(fastifyCookie, {
    secret: config.cookieSecret,
  });

  await app.register(fastifyFormbody);

  await app.register(fastifyCors, {
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      if (origin === config.issuerUrl) return cb(null, true);
      if (
        config.nodeEnv !== 'production' &&
        (origin === 'http://localhost:5173' ||
          origin === 'http://127.0.0.1:5173' ||
          origin === config.demoClientOrigin)
      ) {
        return cb(null, true);
      }
      // Public OIDC endpoints set explicit Access-Control-Allow-Origin headers individually;
      // deny cross-origin credentialed requests to /api/* in production.
      return cb(null, false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
  });

  // Global security headers + global sliding-window rate limit + Prometheus metrics
  app.addHook('onRequest', async (req, reply) => {
    applySecurityHeaders(req, reply, config);

    // Skip rate limit on liveness/readiness probes and static assets
    if (
      req.url === '/healthz' ||
      req.url === '/readyz' ||
      req.url === '/metrics' ||
      req.url.startsWith('/assets/')
    ) {
      return;
    }

    const ip = getClientIp(req);
    const isDiscovery =
      req.url.startsWith('/.well-known/') || req.url.startsWith('/oauth2/jwks.json');
    const max = isDiscovery ? config.rateLimitGlobalMax * 3 : config.rateLimitGlobalMax;

    await enforceRateLimit(
      cache,
      metrics,
      reply,
      isDiscovery ? 'discovery' : 'global',
      ip,
      max,
      config.rateLimitGlobalWindowSec
    );
  });

  app.addHook('onResponse', async (req, reply) => {
    metrics.inc('nsid_http_requests_total', {
      method: req.method,
      status: String(reply.statusCode),
    });
  });

  // Register all API & OIDC routes
  registerHealthRoutes(app, ctx);
  registerOidcRoutes(app, ctx);
  registerAuthRoutes(app, ctx);
  registerAccountRoutes(app, ctx);
  registerDeveloperRoutes(app, ctx);
  registerAdminRoutes(app, ctx);

  // Serve built React SPA from packages/web/dist in single-origin production mode
  const webDistPath = path.resolve(__dirname, '../../web/dist');
  if (fs.existsSync(webDistPath) && fs.existsSync(path.join(webDistPath, 'index.html'))) {
    await app.register(fastifyStatic, {
      root: webDistPath,
      prefix: '/',
      wildcard: false,
    });

    app.setNotFoundHandler((req, reply) => {
      if (
        req.url.startsWith('/api/') ||
        req.url.startsWith('/oauth2/') ||
        req.url.startsWith('/.well-known/')
      ) {
        return reply.code(404).send({
          error: 'not_found',
          error_description: `Endpoint ${req.url} not found.`,
        });
      }
      return reply.sendFile('index.html');
    });
  } else {
    app.setNotFoundHandler((req, reply) => {
      return reply.code(404).send({
        error: 'not_found',
        error_description: `Route ${req.url} not found. Build packages/web or run Vite dev server.`,
      });
    });
  }

  const closeAll = async () => {
    await app.close();
    await cache.close();
    await db.close();
  };

  return { app, ctx, closeAll };
}
