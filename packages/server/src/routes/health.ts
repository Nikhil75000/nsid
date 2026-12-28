import type { FastifyInstance } from 'fastify';
import type { AppContext } from '../context.js';

export function registerHealthRoutes(app: FastifyInstance, ctx: AppContext): void {
  // Liveness probe for load balancers & orchestrators
  app.get('/healthz', async () => {
    return {
      status: 'ok',
      provider: ctx.config.providerName,
      instance: ctx.config.instanceId,
      uptimeSec: Math.floor(process.uptime()),
    };
  });

  // Readiness probe verifying database, cache, and active JWKS signing key
  app.get('/readyz', async (_req, reply) => {
    const [dbOk, cacheOk] = await Promise.all([ctx.db.ping(), ctx.cache.ping()]);
    const keyOk = ctx.jwks.hasActiveKey();
    const ready = dbOk && cacheOk && keyOk;

    reply.code(ready ? 200 : 503).send({
      status: ready ? 'ready' : 'degraded',
      instance: ctx.config.instanceId,
      checks: {
        database: { driver: ctx.db.driver, ok: dbOk },
        cache: { driver: ctx.cache.driver, ok: cacheOk },
        signingKey: { ok: keyOk },
      },
    });
  });

  // Prometheus-compatible metrics endpoint
  app.get('/metrics', async (_req, reply) => {
    reply
      .header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
      .send(ctx.metrics.renderPrometheus(ctx.config.instanceId));
  });
}
