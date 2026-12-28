import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { AppContext } from '../context.js';
import type { SigningAlg } from '../crypto/jwks.js';
import { getClientIp, verifyCsrf } from '../middleware/security.js';
import type { ActiveSession, UserRow } from '../services/session.js';

export function registerAdminRoutes(app: FastifyInstance, ctx: AppContext): void {
  async function requireAdmin(req: FastifyRequest, reply: FastifyReply): Promise<ActiveSession | null> {
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) {
      reply.code(401).send({ error: 'unauthenticated' });
      return null;
    }
    if (session.user.role !== 'admin') {
      reply.code(403).send({ error: 'admin_required' });
      return null;
    }
    return session;
  }

  // System overview & cluster telemetry
  app.get('/api/admin/overview', async (req, reply) => {
    const admin = await requireAdmin(req, reply);
    if (!admin) return;

    const now = Date.now();
    const [usersCnt, clientsCnt, sessionsCnt, tokensCnt, keys] = await Promise.all([
      ctx.db.queryOne<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM users`),
      ctx.db.queryOne<{ cnt: number }>(`SELECT COUNT(*) as cnt FROM oauth_clients`),
      ctx.db.queryOne<{ cnt: number }>(
        `SELECT COUNT(*) as cnt FROM sessions WHERE revoked_at IS NULL AND expires_at > $1`,
        [now]
      ),
      ctx.db.queryOne<{ cnt: number }>(
        `SELECT COUNT(*) as cnt FROM refresh_tokens WHERE status = 'active' AND expires_at > $1`,
        [now]
      ),
      ctx.jwks.listKeys(),
    ]);

    return reply.send({
      providerName: ctx.config.providerName,
      issuerUrl: ctx.config.issuerUrl,
      instanceId: ctx.config.instanceId,
      dbDriver: ctx.db.driver,
      cacheDriver: ctx.cache.driver,
      smtpConfigured: Boolean(ctx.config.smtp),
      uptimeSec: Math.floor(process.uptime()),
      stats: {
        totalUsers: Number(usersCnt?.cnt ?? 0),
        totalClients: Number(clientsCnt?.cnt ?? 0),
        activeSessions: Number(sessionsCnt?.cnt ?? 0),
        activeRefreshTokens: Number(tokensCnt?.cnt ?? 0),
        activeSigningKeys: keys.filter((k) => k.status === 'active').length,
      },
      policies: {
        allowRegistration: ctx.config.allowRegistration,
        allowSelfServiceDevelopers: ctx.config.allowSelfServiceDevelopers,
        allowDynamicClientRegistration: ctx.config.allowDynamicClientRegistration,
        requireEmailVerificationForOidc: ctx.config.requireEmailVerificationForOidc,
        requireHttpsRedirectUris: ctx.config.requireHttpsRedirectUris,
      },
    });
  });

  // JWKS Signing Key Management
  app.get('/api/admin/jwks', async (req, reply) => {
    const admin = await requireAdmin(req, reply);
    if (!admin) return;
    const keys = await ctx.jwks.listKeys();
    return reply.send({ keys });
  });

  app.post('/api/admin/jwks/rotate', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const admin = await requireAdmin(req, reply);
    if (!admin) return;

    const body = (req.body ?? {}) as { alg?: SigningAlg };
    const alg: SigningAlg = body.alg === 'ES256' ? 'ES256' : 'RS256';
    const newKey = await ctx.jwks.generateAndActivateKey(alg);

    await ctx.audit.log({
      eventType: 'admin.jwks.rotated',
      severity: 'warn',
      actorUserId: admin.user.id,
      ipAddress: getClientIp(req),
      metadata: { kid: newKey.kid, alg: newKey.alg },
    });

    return reply.code(201).send({ key: newKey, keys: await ctx.jwks.listKeys() });
  });

  // User Directory & Governance
  app.get('/api/admin/users', async (req, reply) => {
    const admin = await requireAdmin(req, reply);
    if (!admin) return;

    const query = req.query as { q?: string };
    const search = query.q?.trim().toLowerCase();
    const rows = search
      ? await ctx.db.query<UserRow>(
          `SELECT * FROM users WHERE LOWER(email) LIKE $1 OR LOWER(name) LIKE $1 ORDER BY created_at DESC LIMIT 100`,
          [`%${search}%`]
        )
      : await ctx.db.query<UserRow>(`SELECT * FROM users ORDER BY created_at DESC LIMIT 100`);

    return reply.send({
      users: rows.map((u) => ({
        id: u.id,
        email: u.email,
        username: u.username,
        name: u.name,
        role: u.role,
        status: u.status,
        emailVerified: Number(u.email_verified) === 1,
        totpEnabled: Number(u.totp_enabled) === 1,
        createdAt: Number(u.created_at),
      })),
    });
  });

  app.patch('/api/admin/users/:userId', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const admin = await requireAdmin(req, reply);
    if (!admin) return;

    const { userId } = req.params as { userId: string };
    const body = (req.body ?? {}) as {
      role?: 'user' | 'developer' | 'admin';
      status?: 'active' | 'suspended';
      emailVerified?: boolean;
    };

    if (userId === admin.user.id && body.status === 'suspended') {
      return reply.code(400).send({
        error: 'cannot_suspend_self',
        error_description: 'Administrators cannot suspend their own account.',
      });
    }

    const existing = await ctx.db.queryOne<UserRow>(`SELECT * FROM users WHERE id = $1`, [userId]);
    if (!existing) return reply.code(404).send({ error: 'not_found' });

    const nextRole = body.role ?? existing.role;
    const nextStatus = body.status ?? existing.status;
    const nextVerified =
      body.emailVerified !== undefined ? (body.emailVerified ? 1 : 0) : Number(existing.email_verified);

    await ctx.db.execute(
      `UPDATE users SET role = $1, status = $2, email_verified = $3, updated_at = $4 WHERE id = $5`,
      [nextRole, nextStatus, nextVerified, Date.now(), userId]
    );

    if (nextStatus === 'suspended') {
      await ctx.sessions.revokeAllUserSessions(userId);
    }

    await ctx.audit.log({
      eventType: 'admin.user.updated',
      severity: nextStatus === 'suspended' ? 'warn' : 'info',
      actorUserId: admin.user.id,
      ipAddress: getClientIp(req),
      metadata: { targetUserId: userId, role: nextRole, status: nextStatus, emailVerified: nextVerified === 1 },
    });

    return reply.send({ updated: true });
  });

  // Client Governance
  app.get('/api/admin/clients', async (req, reply) => {
    const admin = await requireAdmin(req, reply);
    if (!admin) return;
    const clients = await ctx.clients.listAll();
    return reply.send({ clients });
  });

  app.patch('/api/admin/clients/:clientId', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const admin = await requireAdmin(req, reply);
    if (!admin) return;

    const { clientId } = req.params as { clientId: string };
    const existing = await ctx.clients.findByClientId(clientId);
    if (!existing) return reply.code(404).send({ error: 'not_found' });

    const body = (req.body ?? {}) as {
      isTrustedFirstParty?: boolean;
      isVerified?: boolean;
      status?: 'active' | 'suspended';
    };

    await ctx.db.execute(
      `UPDATE oauth_clients SET
        is_trusted_first_party = $1,
        is_verified = $2,
        status = $3,
        updated_at = $4
       WHERE client_id = $5`,
      [
        body.isTrustedFirstParty !== undefined
          ? body.isTrustedFirstParty
            ? 1
            : 0
          : existing.isTrustedFirstParty
            ? 1
            : 0,
        body.isVerified !== undefined ? (body.isVerified ? 1 : 0) : existing.isVerified ? 1 : 0,
        body.status ?? existing.status,
        Date.now(),
        clientId,
      ]
    );

    await ctx.audit.log({
      eventType: 'admin.client.governance_updated',
      severity: body.status === 'suspended' ? 'warn' : 'info',
      actorUserId: admin.user.id,
      clientId,
      ipAddress: getClientIp(req),
      metadata: body,
    });

    return reply.send({ client: await ctx.clients.findByClientId(clientId) });
  });

  // System Audit Log Explorer
  app.get('/api/admin/audit-logs', async (req, reply) => {
    const admin = await requireAdmin(req, reply);
    if (!admin) return;

    const q = req.query as { eventType?: string; severity?: string; clientId?: string; limit?: string };
    const logs = await ctx.audit.listSystem({
      eventType: q.eventType || undefined,
      severity: q.severity || undefined,
      clientId: q.clientId || undefined,
      limit: q.limit ? Number(q.limit) : 100,
    });

    return reply.send({
      logs: logs.map((l) => ({
        id: l.id,
        eventType: l.event_type,
        severity: l.severity,
        actorUserId: l.actor_user_id,
        clientId: l.client_id,
        ipAddress: l.ip_address,
        userAgent: l.user_agent,
        metadata: JSON.parse(l.metadata_json),
        createdAt: Number(l.created_at),
      })),
    });
  });

  // Built-in Zero-SMTP Local Email Outbox Viewer
  app.get('/api/admin/outbox', async (req, reply) => {
    const admin = await requireAdmin(req, reply);
    if (!admin) return;
    const emails = await ctx.mailer.listOutbox(50);
    return reply.send({
      smtpConfigured: Boolean(ctx.config.smtp),
      emails: emails.map((e) => ({
        id: e.id,
        toEmail: e.to_email,
        subject: e.subject,
        bodyText: e.body_text,
        status: e.status,
        errorMessage: e.error_message,
        createdAt: Number(e.created_at),
      })),
    });
  });
}
