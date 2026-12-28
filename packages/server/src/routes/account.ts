import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppContext } from '../context.js';
import {
  decryptAtRest,
  encryptAtRest,
  generateUuid,
  randomToken,
  sha256Hex,
} from '../crypto/encryption.js';
import { hashSecret, validatePasswordStrength, verifySecret } from '../crypto/passwords.js';
import {
  buildOtpAuthUri,
  generateRecoveryCodes,
  generateTotpQrSvg,
  generateTotpSecret,
  verifyTotpToken,
} from '../crypto/totp.js';
import { getClientIp, verifyCsrf } from '../middleware/security.js';
import { describeScope } from '../services/oidc.js';

const profileUpdateSchema = z.object({
  name: z.string().min(1).max(120),
  username: z
    .string()
    .regex(/^[a-zA-Z0-9_.-]{3,32}$/)
    .optional()
    .or(z.literal(''))
    .nullable(),
  phoneNumber: z.string().max(32).optional().or(z.literal('')).nullable(),
  picture: z.string().url().max(512).optional().or(z.literal('')).nullable(),
});

export function registerAccountRoutes(app: FastifyInstance, ctx: AppContext): void {
  // Update Profile
  app.patch('/api/account/profile', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const parsed = profileUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        error_description: parsed.error.issues[0]?.message ?? 'Invalid profile data.',
      });
    }

    const { name, username, phoneNumber, picture } = parsed.data;
    const normalizedUsername = username?.trim().toLowerCase() || null;

    if (normalizedUsername && normalizedUsername !== session.user.username) {
      const taken = await ctx.db.queryOne<{ id: string }>(
        `SELECT id FROM users WHERE username = $1 AND id != $2`,
        [normalizedUsername, session.user.id]
      );
      if (taken) {
        return reply.code(409).send({
          error: 'username_taken',
          error_description: 'That username is already in use.',
        });
      }
    }

    const parts = name.trim().split(/\s+/);
    const now = Date.now();
    await ctx.db.execute(
      `UPDATE users SET
        name = $1, given_name = $2, family_name = $3,
        username = $4, phone_number = $5, picture = $6, updated_at = $7
       WHERE id = $8`,
      [
        name.trim(),
        parts[0] ?? name.trim(),
        parts.slice(1).join(' ') || null,
        normalizedUsername,
        phoneNumber?.trim() || null,
        picture?.trim() || null,
        now,
        session.user.id,
      ]
    );

    await ctx.audit.log({
      eventType: 'account.profile.updated',
      actorUserId: session.user.id,
      ipAddress: getClientIp(req),
    });

    return reply.send({ updated: true });
  });

  // Resend verification email
  app.post('/api/account/resend-verification', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });
    if (session.user.email_verified === 1) {
      return reply.send({ alreadyVerified: true });
    }

    const token = randomToken(32);
    const now = Date.now();
    await ctx.db.execute(
      `INSERT INTO verification_tokens (token_hash, user_id, purpose, expires_at, used_at, created_at)
       VALUES ($1, $2, 'email_verify', $3, NULL, $4)`,
      [sha256Hex(token), session.user.id, now + 24 * 60 * 60 * 1000, now]
    );
    await ctx.mailer.sendVerificationEmail(session.user.email, session.user.name, token);
    return reply.send({ sent: true });
  });

  // Change password
  app.post('/api/account/password', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const body = (req.body ?? {}) as {
      currentPassword?: string;
      newPassword?: string;
      revokeOtherSessions?: boolean;
    };
    if (!body.currentPassword || !body.newPassword) {
      return reply.code(400).send({ error: 'invalid_request' });
    }

    const valid = await verifySecret(body.currentPassword, session.user.password_hash);
    if (!valid) {
      return reply.code(401).send({
        error: 'invalid_password',
        error_description: 'Current password is incorrect.',
      });
    }

    const strengthErr = validatePasswordStrength(body.newPassword);
    if (strengthErr) {
      return reply.code(400).send({ error: 'weak_password', error_description: strengthErr });
    }

    const newHash = await hashSecret(body.newPassword);
    await ctx.db.execute(`UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3`, [
      newHash,
      Date.now(),
      session.user.id,
    ]);

    if (body.revokeOtherSessions !== false) {
      await ctx.sessions.revokeAllUserSessions(session.user.id, session.sessionId);
    }

    await ctx.audit.log({
      eventType: 'account.password.changed',
      actorUserId: session.user.id,
      ipAddress: getClientIp(req),
    });

    return reply.send({ changed: true });
  });

  // 2FA (TOTP) Enrollment Step 1: Generate secret & pure local SVG QR code
  app.post('/api/account/2fa/setup', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const secret = generateTotpSecret();
    const otpAuthUri = buildOtpAuthUri(ctx.config.providerName, session.user.email, secret);
    const qrSvg = await generateTotpQrSvg(otpAuthUri);
    const encSecret = encryptAtRest(secret, ctx.config.masterEncryptionKey, 'totp-secret');

    await ctx.cache.set(`totp_setup:${session.user.id}`, encSecret, 600);
    return reply.send({ secret, otpAuthUri, qrSvg });
  });

  // 2FA Enrollment Step 2: Confirm with 6-digit code & return 10 one-time recovery codes
  app.post('/api/account/2fa/confirm', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const body = (req.body ?? {}) as { code?: string };
    if (!body.code) return reply.code(400).send({ error: 'invalid_request' });

    const encSecret = await ctx.cache.get(`totp_setup:${session.user.id}`);
    if (!encSecret) {
      return reply.code(400).send({
        error: 'setup_expired',
        error_description: '2FA setup session expired. Please generate a new QR code.',
      });
    }

    const secret = decryptAtRest(encSecret, ctx.config.masterEncryptionKey, 'totp-secret');
    if (!verifyTotpToken(secret, body.code)) {
      return reply.code(400).send({
        error: 'invalid_totp_code',
        error_description: 'The 6-digit authenticator code is incorrect.',
      });
    }

    const recoveryCodes = generateRecoveryCodes(10);
    const now = Date.now();
    const hashedCodes = await Promise.all(
      recoveryCodes.map(async (code) => ({ id: generateUuid(), hash: await hashSecret(code) }))
    );

    await ctx.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE users SET totp_secret_enc = $1, totp_enabled = 1, updated_at = $2 WHERE id = $3`,
        [encSecret, now, session.user.id]
      );
      await tx.execute(`DELETE FROM user_recovery_codes WHERE user_id = $1`, [session.user.id]);
      for (const rc of hashedCodes) {
        await tx.execute(
          `INSERT INTO user_recovery_codes (id, user_id, code_hash, used_at, created_at)
           VALUES ($1, $2, $3, NULL, $4)`,
          [rc.id, session.user.id, rc.hash, now]
        );
      }
    });

    await ctx.cache.del(`totp_setup:${session.user.id}`);
    await ctx.audit.log({
      eventType: 'account.2fa.enabled',
      actorUserId: session.user.id,
      ipAddress: getClientIp(req),
    });

    return reply.send({ enabled: true, recoveryCodes });
  });

  // Disable 2FA (requires password)
  app.post('/api/account/2fa/disable', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const body = (req.body ?? {}) as { password?: string };
    if (!body.password || !(await verifySecret(body.password, session.user.password_hash))) {
      return reply.code(401).send({
        error: 'invalid_password',
        error_description: 'Password verification failed.',
      });
    }

    await ctx.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, updated_at = $1 WHERE id = $2`,
        [Date.now(), session.user.id]
      );
      await tx.execute(`DELETE FROM user_recovery_codes WHERE user_id = $1`, [session.user.id]);
    });

    await ctx.audit.log({
      eventType: 'account.2fa.disabled',
      severity: 'warn',
      actorUserId: session.user.id,
      ipAddress: getClientIp(req),
    });

    return reply.send({ enabled: false });
  });

  // Active Sessions
  app.get('/api/account/sessions', async (req, reply) => {
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });
    const sessions = await ctx.sessions.listUserSessions(session.user.id, session.sessionId);
    return reply.send({ sessions });
  });

  app.delete('/api/account/sessions/:sessionId', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });
    const { sessionId } = req.params as { sessionId: string };
    await ctx.sessions.revokeSessionById(sessionId, session.user.id);
    return reply.send({ revoked: true });
  });

  app.post('/api/account/sessions/revoke-others', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });
    await ctx.sessions.revokeAllUserSessions(session.user.id, session.sessionId);
    return reply.send({ revoked: true });
  });

  // Connected Third-Party Apps (Consents)
  app.get('/api/account/connected-apps', async (req, reply) => {
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const rows = await ctx.db.query<{
      client_id: string;
      scopes_json: string;
      created_at: number;
      updated_at: number;
      name: string;
      description: string;
      logo_url: string | null;
      homepage_url: string | null;
      is_verified: number;
    }>(
      `SELECT uc.client_id, uc.scopes_json, uc.created_at, uc.updated_at,
              c.name, c.description, c.logo_url, c.homepage_url, c.is_verified
       FROM user_consents uc
       JOIN oauth_clients c ON c.client_id = uc.client_id
       WHERE uc.user_id = $1
       ORDER BY uc.updated_at DESC`,
      [session.user.id]
    );

    return reply.send({
      apps: rows.map((r) => ({
        clientId: r.client_id,
        name: r.name,
        description: r.description,
        logoUrl: r.logo_url,
        homepageUrl: r.homepage_url,
        isVerified: Number(r.is_verified) === 1,
        scopes: (JSON.parse(r.scopes_json) as string[]).map(describeScope),
        grantedAt: Number(r.created_at),
        updatedAt: Number(r.updated_at),
      })),
    });
  });

  app.delete('/api/account/connected-apps/:clientId', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const { clientId } = req.params as { clientId: string };
    await ctx.oidc.revokeUserClientAccess(session.user.id, clientId);
    await ctx.audit.log({
      eventType: 'account.app.revoked',
      actorUserId: session.user.id,
      clientId,
      ipAddress: getClientIp(req),
    });
    return reply.send({ revoked: true });
  });

  // Personal Security Activity Log
  app.get('/api/account/activity', async (req, reply) => {
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });
    const logs = await ctx.audit.listForUser(session.user.id, 60);
    return reply.send({
      events: logs.map((l) => ({
        id: l.id,
        eventType: l.event_type,
        severity: l.severity,
        clientId: l.client_id,
        ipAddress: l.ip_address,
        userAgent: l.user_agent,
        metadata: JSON.parse(l.metadata_json),
        createdAt: Number(l.created_at),
      })),
    });
  });
}
