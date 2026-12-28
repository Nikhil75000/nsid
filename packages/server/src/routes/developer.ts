import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppContext } from '../context.js';
import { getClientIp, verifyCsrf } from '../middleware/security.js';
import type { ActiveSession } from '../services/session.js';

const createClientSchema = z.object({
  name: z.string().min(2).max(100),
  description: z.string().max(400).optional(),
  clientType: z.enum(['web', 'spa', 'native', 'm2m', 'device']),
  logoUrl: z.string().url().max(512).optional().or(z.literal('')).nullable(),
  homepageUrl: z.string().url().max(512).optional().or(z.literal('')).nullable(),
  privacyUrl: z.string().url().max(512).optional().or(z.literal('')).nullable(),
  tosUrl: z.string().url().max(512).optional().or(z.literal('')).nullable(),
  redirectUris: z.array(z.string()).default([]),
  postLogoutRedirectUris: z.array(z.string()).default([]),
  grantTypes: z.array(z.string()).optional(),
  allowedScopes: z.array(z.string()).optional(),
  subjectType: z.enum(['public', 'pairwise']).default('public'),
  requirePkce: z.boolean().optional(),
  accessTokenTtl: z.number().int().min(60).max(86400).optional(),
  idTokenTtl: z.number().int().min(60).max(86400).optional(),
  refreshTokenTtl: z.number().int().min(300).max(31536000).optional(),
});

const updateClientSchema = createClientSchema.partial();

function canAccessDeveloperConsole(session: ActiveSession, allowSelfService: boolean): boolean {
  if (session.user.role === 'admin' || session.user.role === 'developer') return true;
  return allowSelfService;
}

export function registerDeveloperRoutes(app: FastifyInstance, ctx: AppContext): void {
  // List developer's own OAuth/OIDC clients
  app.get('/api/developer/clients', async (req, reply) => {
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });
    if (!canAccessDeveloperConsole(session, ctx.config.allowSelfServiceDevelopers)) {
      return reply.code(403).send({ error: 'developer_access_required' });
    }

    const clients = await ctx.clients.listByOwner(session.user.id);
    return reply.send({ clients });
  });

  // Create a new OAuth/OIDC client
  app.post('/api/developer/clients', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });
    if (!canAccessDeveloperConsole(session, ctx.config.allowSelfServiceDevelopers)) {
      return reply.code(403).send({ error: 'developer_access_required' });
    }

    const parsed = createClientSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        error_description: parsed.error.issues[0]?.message ?? 'Invalid client configuration.',
      });
    }

    const data = parsed.data;
    if (data.clientType !== 'm2m' && data.clientType !== 'device' && data.redirectUris.length === 0) {
      return reply.code(400).send({
        error: 'validation_error',
        error_description: 'At least one Redirect URI is required for interactive clients.',
      });
    }

    try {
      const { client, plainSecret } = await ctx.clients.createClient({
        ownerUserId: session.user.id,
        ...data,
      });

      await ctx.audit.log({
        eventType: 'developer.client.created',
        actorUserId: session.user.id,
        clientId: client.clientId,
        ipAddress: getClientIp(req),
        metadata: { name: client.name, clientType: client.clientType },
      });

      return reply.code(201).send({
        client,
        clientSecret: plainSecret, // Shown ONCE upon creation
      });
    } catch (err) {
      return reply.code(400).send({
        error: 'invalid_client_config',
        error_description: err instanceof Error ? err.message : 'Invalid client configuration.',
      });
    }
  });

  // Get client detail + secrets metadata + analytics
  app.get('/api/developer/clients/:clientId', async (req, reply) => {
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const { clientId } = req.params as { clientId: string };
    const client = await ctx.clients.findByClientId(clientId);
    if (!client) return reply.code(404).send({ error: 'not_found' });
    if (client.ownerUserId !== session.user.id && session.user.role !== 'admin') {
      return reply.code(403).send({ error: 'forbidden' });
    }

    const [secrets, recentEvents, consentCount, activeRefreshCount, tokens7d] = await Promise.all([
      ctx.clients.listClientSecrets(client.clientId),
      ctx.audit.listForClient(client.clientId, 25),
      ctx.db.queryOne<{ cnt: number }>(
        `SELECT COUNT(*) as cnt FROM user_consents WHERE client_id = $1`,
        [client.clientId]
      ),
      ctx.db.queryOne<{ cnt: number }>(
        `SELECT COUNT(*) as cnt FROM refresh_tokens WHERE client_id = $1 AND status = 'active' AND expires_at > $2`,
        [client.clientId, Date.now()]
      ),
      ctx.db.queryOne<{ cnt: number }>(
        `SELECT COUNT(*) as cnt FROM audit_logs WHERE client_id = $1 AND event_type = 'oauth.token.issued' AND created_at > $2`,
        [client.clientId, Date.now() - 7 * 24 * 60 * 60 * 1000]
      ),
    ]);

    return reply.send({
      client,
      secrets,
      analytics: {
        connectedUsers: Number(consentCount?.cnt ?? 0),
        activeRefreshTokens: Number(activeRefreshCount?.cnt ?? 0),
        tokensIssued7d: Number(tokens7d?.cnt ?? 0),
      },
      recentEvents: recentEvents.map((e) => ({
        id: e.id,
        eventType: e.event_type,
        severity: e.severity,
        ipAddress: e.ip_address,
        metadata: JSON.parse(e.metadata_json),
        createdAt: Number(e.created_at),
      })),
    });
  });

  // Update client settings
  app.patch('/api/developer/clients/:clientId', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const { clientId } = req.params as { clientId: string };
    const existing = await ctx.clients.findByClientId(clientId);
    if (!existing) return reply.code(404).send({ error: 'not_found' });
    if (existing.ownerUserId !== session.user.id && session.user.role !== 'admin') {
      return reply.code(403).send({ error: 'forbidden' });
    }

    const parsed = updateClientSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        error_description: parsed.error.issues[0]?.message ?? 'Invalid update payload.',
      });
    }

    try {
      const updated = await ctx.clients.updateClient(clientId, parsed.data);
      await ctx.audit.log({
        eventType: 'developer.client.updated',
        actorUserId: session.user.id,
        clientId,
        ipAddress: getClientIp(req),
      });
      return reply.send({ client: updated });
    } catch (err) {
      return reply.code(400).send({
        error: 'invalid_client_config',
        error_description: err instanceof Error ? err.message : 'Invalid configuration.',
      });
    }
  });

  // Delete client
  app.delete('/api/developer/clients/:clientId', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const { clientId } = req.params as { clientId: string };
    const existing = await ctx.clients.findByClientId(clientId);
    if (!existing) return reply.code(404).send({ error: 'not_found' });
    if (existing.ownerUserId !== session.user.id && session.user.role !== 'admin') {
      return reply.code(403).send({ error: 'forbidden' });
    }

    await ctx.clients.deleteClient(clientId);
    await ctx.audit.log({
      eventType: 'developer.client.deleted',
      severity: 'warn',
      actorUserId: session.user.id,
      clientId,
      ipAddress: getClientIp(req),
    });
    return reply.send({ deleted: true });
  });

  // Zero-Downtime Dual Secret Rotation: create a new active secret
  app.post('/api/developer/clients/:clientId/secrets', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const { clientId } = req.params as { clientId: string };
    const existing = await ctx.clients.findByClientId(clientId);
    if (!existing) return reply.code(404).send({ error: 'not_found' });
    if (existing.ownerUserId !== session.user.id && session.user.role !== 'admin') {
      return reply.code(403).send({ error: 'forbidden' });
    }
    if (existing.isPublic) {
      return reply.code(400).send({
        error: 'public_client',
        error_description: 'Public clients (SPA/Native/Device) do not use client secrets.',
      });
    }

    const body = (req.body ?? {}) as { label?: string };
    try {
      const created = await ctx.clients.createClientSecret(
        clientId,
        body.label?.trim() || 'Secondary Secret'
      );
      await ctx.audit.log({
        eventType: 'developer.client.secret_created',
        actorUserId: session.user.id,
        clientId,
        ipAddress: getClientIp(req),
      });
      return reply.code(201).send({
        secret: created.metadata,
        clientSecret: created.plainSecret,
      });
    } catch (err) {
      return reply.code(400).send({
        error: 'secret_limit_reached',
        error_description: err instanceof Error ? err.message : 'Unable to create secret.',
      });
    }
  });

  // Revoke an old client secret
  app.delete('/api/developer/clients/:clientId/secrets/:secretId', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const { clientId, secretId } = req.params as { clientId: string; secretId: string };
    const existing = await ctx.clients.findByClientId(clientId);
    if (!existing) return reply.code(404).send({ error: 'not_found' });
    if (existing.ownerUserId !== session.user.id && session.user.role !== 'admin') {
      return reply.code(403).send({ error: 'forbidden' });
    }

    await ctx.clients.revokeClientSecret(clientId, secretId);
    await ctx.audit.log({
      eventType: 'developer.client.secret_revoked',
      severity: 'warn',
      actorUserId: session.user.id,
      clientId,
      ipAddress: getClientIp(req),
      metadata: { secretId },
    });
    return reply.send({ revoked: true });
  });
}
