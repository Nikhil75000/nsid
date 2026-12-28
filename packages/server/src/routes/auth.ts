import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppContext } from '../context.js';
import {
  decryptAtRest,
  generateUuid,
  randomToken,
  sha256Hex,
} from '../crypto/encryption.js';
import {
  dummyVerifySecret,
  hashSecret,
  validatePasswordStrength,
  verifySecret,
} from '../crypto/passwords.js';
import { verifyTotpToken } from '../crypto/totp.js';
import {
  enforceRateLimit,
  ensureCsrfCookie,
  getClientIp,
  verifyCsrf,
} from '../middleware/security.js';
import type { UserRow } from '../services/session.js';

function sanitizeUser(u: UserRow) {
  return {
    id: u.id,
    email: u.email,
    username: u.username,
    name: u.name,
    givenName: u.given_name,
    familyName: u.family_name,
    picture: u.picture,
    phoneNumber: u.phone_number,
    emailVerified: Number(u.email_verified) === 1,
    phoneVerified: Number(u.phone_verified) === 1,
    role: u.role,
    status: u.status,
    totpEnabled: Number(u.totp_enabled) === 1,
    createdAt: Number(u.created_at),
    updatedAt: Number(u.updated_at),
  };
}

const registerSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(10).max(128),
  name: z.string().min(1).max(120),
  username: z
    .string()
    .regex(/^[a-zA-Z0-9_.-]{3,32}$/)
    .optional()
    .or(z.literal('')),
  txId: z.string().optional(),
});

const loginSchema = z.object({
  identifier: z.string().min(1).max(254),
  password: z.string().min(1).max(128),
  txId: z.string().optional(),
});

export function registerAuthRoutes(app: FastifyInstance, ctx: AppContext): void {
  // Public branding + CSRF bootstrap for SPA
  app.get('/api/public/config', async (req, reply) => {
    const csrfToken = ensureCsrfCookie(req, reply, ctx.config);
    const session = await ctx.sessions.getActiveSession(req);
    const accounts = await ctx.sessions.listBrowserAccounts(req);

    return reply.send({
      providerName: ctx.config.providerName,
      providerTagline: ctx.config.providerTagline,
      issuerUrl: ctx.config.issuerUrl,
      allowRegistration: ctx.config.allowRegistration,
      allowSelfServiceDevelopers: ctx.config.allowSelfServiceDevelopers,
      demoClientOrigin: ctx.config.bootstrapDemoClient ? ctx.config.demoClientOrigin : null,
      csrfToken,
      authenticated: session !== null,
      user: session ? sanitizeUser(session.user) : null,
      browserAccounts: accounts,
    });
  });

  // Current user + browser accounts
  app.get('/api/auth/me', async (req, reply) => {
    const csrfToken = ensureCsrfCookie(req, reply, ctx.config);
    const session = await ctx.sessions.getActiveSession(req);
    const accounts = await ctx.sessions.listBrowserAccounts(req);
    if (!session) {
      return reply.send({ authenticated: false, user: null, browserAccounts: accounts, csrfToken });
    }
    return reply.send({
      authenticated: true,
      sessionId: session.sessionId,
      authTime: session.authTime,
      amr: session.amr,
      user: sanitizeUser(session.user),
      browserAccounts: accounts,
      csrfToken,
    });
  });

  // Register new account
  app.post('/api/auth/register', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    if (!ctx.config.allowRegistration) {
      return reply.code(403).send({
        error: 'registration_disabled',
        error_description: 'Public registration is disabled.',
      });
    }

    const ip = getClientIp(req);
    const rlOk = await enforceRateLimit(ctx.cache, ctx.metrics, reply, 'register', ip, 10, 3600);
    if (!rlOk) return;

    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        error_description: parsed.error.issues[0]?.message ?? 'Invalid input.',
      });
    }

    const { email, password, name, username, txId } = parsed.data;
    const strengthErr = validatePasswordStrength(password);
    if (strengthErr) {
      return reply.code(400).send({ error: 'weak_password', error_description: strengthErr });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const normalizedUsername = username?.trim().toLowerCase() || null;

    const existing = await ctx.db.queryOne<{ id: string }>(
      `SELECT id FROM users WHERE email = $1 OR ($2 IS NOT NULL AND username = $2)`,
      [normalizedEmail, normalizedUsername]
    );
    if (existing) {
      return reply.code(409).send({
        error: 'account_exists',
        error_description: 'An account with this email or username already exists.',
      });
    }

    const userId = generateUuid();
    const now = Date.now();
    const passwordHash = await hashSecret(password);
    const parts = name.trim().split(/\s+/);
    const role = ctx.config.allowSelfServiceDevelopers ? 'developer' : 'user';

    await ctx.db.execute(
      `INSERT INTO users (
        id, email, username, password_hash, name, given_name, family_name,
        email_verified, phone_verified, role, status, totp_enabled,
        failed_login_attempts, created_at, updated_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7,
        0, 0, $8, 'active', 0,
        0, $9, $10
      )`,
      [
        userId,
        normalizedEmail,
        normalizedUsername,
        passwordHash,
        name.trim(),
        parts[0] ?? name.trim(),
        parts.slice(1).join(' ') || null,
        role,
        now,
        now,
      ]
    );

    // Issue email verification token (24h TTL)
    const verifyToken = randomToken(32);
    await ctx.db.execute(
      `INSERT INTO verification_tokens (token_hash, user_id, purpose, expires_at, used_at, created_at)
       VALUES ($1, $2, 'email_verify', $3, NULL, $4)`,
      [sha256Hex(verifyToken), userId, now + 24 * 60 * 60 * 1000, now]
    );
    await ctx.mailer.sendVerificationEmail(normalizedEmail, name.trim(), verifyToken);

    const user = await ctx.db.queryOne<UserRow>(`SELECT * FROM users WHERE id = $1`, [userId]);
    if (!user) return reply.code(500).send({ error: 'internal_error' });

    await ctx.sessions.createSession(user, ['pwd'], req, reply);
    await ctx.audit.log({
      eventType: 'auth.register',
      actorUserId: userId,
      ipAddress: ip,
      userAgent: String(req.headers['user-agent'] ?? ''),
      metadata: { email: normalizedEmail },
    });
    ctx.metrics.inc('nsid_auth_events_total', { event: 'register', outcome: 'success' });

    return reply.code(201).send({
      user: sanitizeUser(user),
      redirectTo: txId ? `/oauth2/authorize/resume?tx=${encodeURIComponent(txId)}` : '/account',
    });
  });

  // Password Login (with brute-force protection, constant-time dummy verification & MFA step-up)
  app.post('/api/auth/login', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const ip = getClientIp(req);
    const ua = String(req.headers['user-agent'] ?? '');

    const rlOk = await enforceRateLimit(
      ctx.cache,
      ctx.metrics,
      reply,
      'login',
      ip,
      ctx.config.rateLimitLoginMax,
      ctx.config.rateLimitLoginWindowSec
    );
    if (!rlOk) return;

    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        error_description: 'Email/username and password are required.',
      });
    }

    const { identifier, password, txId } = parsed.data;
    const normalized = identifier.trim().toLowerCase();
    const now = Date.now();

    const user = await ctx.db.queryOne<UserRow>(
      `SELECT * FROM users WHERE email = $1 OR username = $1`,
      [normalized]
    );

    if (!user) {
      await dummyVerifySecret(password);
      ctx.metrics.inc('nsid_auth_events_total', { event: 'login', outcome: 'invalid_credentials' });
      return reply.code(401).send({
        error: 'invalid_credentials',
        error_description: 'Invalid email/username or password.',
      });
    }

    if (user.status !== 'active') {
      await dummyVerifySecret(password);
      return reply.code(403).send({
        error: 'account_suspended',
        error_description: 'This account has been suspended. Contact an administrator.',
      });
    }

    if (user.locked_until && Number(user.locked_until) > now) {
      const retrySec = Math.ceil((Number(user.locked_until) - now) / 1000);
      return reply.code(423).send({
        error: 'account_locked',
        error_description: `Account temporarily locked due to repeated failed attempts. Try again in ${Math.ceil(retrySec / 60)} minute(s).`,
        retry_after: retrySec,
      });
    }

    const valid = await verifySecret(password, user.password_hash);
    if (!valid) {
      const nextAttempts = Number(user.failed_login_attempts) + 1;
      const lockedUntil =
        nextAttempts >= ctx.config.accountLockoutThreshold
          ? now + ctx.config.accountLockoutMinutes * 60_000
          : null;

      await ctx.db.execute(
        `UPDATE users SET failed_login_attempts = $1, locked_until = $2, updated_at = $3 WHERE id = $4`,
        [nextAttempts, lockedUntil, now, user.id]
      );
      await ctx.audit.log({
        eventType: lockedUntil ? 'auth.login.locked' : 'auth.login.failed',
        severity: lockedUntil ? 'warn' : 'info',
        actorUserId: user.id,
        ipAddress: ip,
        userAgent: ua,
        metadata: { attempts: nextAttempts },
      });
      ctx.metrics.inc('nsid_auth_events_total', { event: 'login', outcome: 'invalid_credentials' });

      return reply.code(401).send({
        error: 'invalid_credentials',
        error_description: 'Invalid email/username or password.',
      });
    }

    // Password valid — reset lockout counters
    if (Number(user.failed_login_attempts) > 0 || user.locked_until !== null) {
      await ctx.db.execute(
        `UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = $1 WHERE id = $2`,
        [now, user.id]
      );
    }

    // If TOTP 2FA is enabled, require second factor before creating session cookie
    if (Number(user.totp_enabled) === 1 && user.totp_secret_enc) {
      const mfaToken = randomToken(32);
      await ctx.cache.set(
        `mfa_tx:${mfaToken}`,
        JSON.stringify({ userId: user.id, txId: txId ?? null }),
        300
      );
      return reply.send({
        mfaRequired: true,
        mfaToken,
        email: user.email,
      });
    }

    await ctx.sessions.createSession(user, ['pwd'], req, reply);
    await ctx.audit.log({
      eventType: 'auth.login.success',
      actorUserId: user.id,
      ipAddress: ip,
      userAgent: ua,
      metadata: { amr: ['pwd'] },
    });
    ctx.metrics.inc('nsid_auth_events_total', { event: 'login', outcome: 'success' });

    return reply.send({
      mfaRequired: false,
      user: sanitizeUser(user),
      redirectTo: txId
        ? `/oauth2/authorize/resume?tx=${encodeURIComponent(txId)}&selected=1`
        : '/account',
    });
  });

  // MFA Verification (TOTP 6-digit OR single-use Recovery Code)
  app.post('/api/auth/mfa/verify', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const ip = getClientIp(req);
    const ua = String(req.headers['user-agent'] ?? '');

    const rlOk = await enforceRateLimit(ctx.cache, ctx.metrics, reply, 'mfa', ip, 10, 900);
    if (!rlOk) return;

    const body = (req.body ?? {}) as { mfaToken?: string; code?: string };
    if (!body.mfaToken || !body.code) {
      return reply.code(400).send({
        error: 'invalid_request',
        error_description: 'mfaToken and verification code are required.',
      });
    }

    const rawTx = await ctx.cache.get(`mfa_tx:${body.mfaToken}`);
    if (!rawTx) {
      return reply.code(401).send({
        error: 'mfa_expired',
        error_description: 'Verification challenge expired. Please sign in again.',
      });
    }

    const { userId, txId } = JSON.parse(rawTx) as { userId: string; txId: string | null };
    const user = await ctx.db.queryOne<UserRow>(
      `SELECT * FROM users WHERE id = $1 AND status = 'active'`,
      [userId]
    );
    if (!user || !user.totp_secret_enc) {
      return reply.code(401).send({ error: 'invalid_mfa' });
    }

    const code = body.code.trim();
    let verified = false;
    let method = 'otp';

    if (/^\d{6}$/.test(code.replace(/\s+/g, ''))) {
      const secret = decryptAtRest(user.totp_secret_enc, ctx.config.masterEncryptionKey, 'totp-secret');
      verified = verifyTotpToken(secret, code);
    } else {
      // Check hashed single-use recovery codes
      const normalizedRecovery = code.toUpperCase();
      const codes = await ctx.db.query<{ id: string; code_hash: string }>(
        `SELECT id, code_hash FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`,
        [user.id]
      );
      for (const rc of codes) {
        if (await verifySecret(normalizedRecovery, rc.code_hash)) {
          const consumed = await ctx.db.execute(
            `UPDATE user_recovery_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL`,
            [Date.now(), rc.id]
          );
          if (consumed.rowCount > 0) {
            verified = true;
            method = 'recovery_code';
            break;
          }
        }
      }
    }

    if (!verified) {
      await ctx.audit.log({
        eventType: 'auth.mfa.failed',
        severity: 'warn',
        actorUserId: user.id,
        ipAddress: ip,
        userAgent: ua,
      });
      return reply.code(401).send({
        error: 'invalid_mfa_code',
        error_description: 'Invalid authenticator or recovery code.',
      });
    }

    await ctx.cache.del(`mfa_tx:${body.mfaToken}`);
    await ctx.sessions.createSession(user, ['pwd', method], req, reply);
    await ctx.audit.log({
      eventType: 'auth.login.success',
      actorUserId: user.id,
      ipAddress: ip,
      userAgent: ua,
      metadata: { amr: ['pwd', method] },
    });

    return reply.send({
      user: sanitizeUser(user),
      redirectTo: txId
        ? `/oauth2/authorize/resume?tx=${encodeURIComponent(txId)}&selected=1`
        : '/account',
    });
  });

  // Google-style Account Chooser: switch active account inside current browser session
  app.post('/api/auth/switch-account', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const body = (req.body ?? {}) as { userId?: string; txId?: string };
    if (!body.userId) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const ok = await ctx.sessions.switchBrowserAccount(req, reply, body.userId);
    if (!ok) {
      return reply.code(404).send({
        error: 'account_session_not_found',
        error_description: 'Selected account session is no longer active. Please sign in again.',
      });
    }
    return reply.send({
      switched: true,
      redirectTo: body.txId
        ? `/oauth2/authorize/resume?tx=${encodeURIComponent(body.txId)}&selected=1`
        : '/account',
    });
  });

  // Logout (current account or all accounts on this browser)
  app.post('/api/auth/logout', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const body = (req.body ?? {}) as { allAccounts?: boolean };
    const session = await ctx.sessions.getActiveSession(req);
    if (body.allAccounts) {
      await ctx.sessions.revokeAllBrowserSessions(req, reply);
    } else {
      await ctx.sessions.revokeCurrentSession(req, reply);
    }
    if (session) {
      await ctx.audit.log({
        eventType: 'auth.logout',
        actorUserId: session.user.id,
        ipAddress: getClientIp(req),
        userAgent: String(req.headers['user-agent'] ?? ''),
      });
    }
    return reply.send({ loggedOut: true });
  });

  // Verify email via single-use token
  app.post('/api/auth/verify-email', async (req, reply) => {
    const body = (req.body ?? {}) as { token?: string };
    if (!body.token) {
      return reply.code(400).send({ error: 'invalid_token' });
    }
    const hash = sha256Hex(body.token);
    const now = Date.now();
    const row = await ctx.db.queryOne<{ user_id: string }>(
      `UPDATE verification_tokens
       SET used_at = $1
       WHERE token_hash = $2 AND purpose = 'email_verify' AND used_at IS NULL AND expires_at > $3
       RETURNING user_id`,
      [now, hash, now]
    );
    if (!row) {
      return reply.code(400).send({
        error: 'invalid_or_expired_token',
        error_description: 'Verification link is invalid or has expired.',
      });
    }
    await ctx.db.execute(
      `UPDATE users SET email_verified = 1, updated_at = $1 WHERE id = $2`,
      [now, row.user_id]
    );
    await ctx.audit.log({
      eventType: 'auth.email.verified',
      actorUserId: row.user_id,
      ipAddress: getClientIp(req),
    });
    return reply.send({ verified: true });
  });

  // Request Password Reset (constant response to prevent email enumeration)
  app.post('/api/auth/forgot-password', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const ip = getClientIp(req);
    const rlOk = await enforceRateLimit(ctx.cache, ctx.metrics, reply, 'forgot_pw', ip, 5, 3600);
    if (!rlOk) return;

    const body = (req.body ?? {}) as { email?: string };
    const email = body.email?.trim().toLowerCase();
    if (email) {
      const user = await ctx.db.queryOne<UserRow>(
        `SELECT * FROM users WHERE email = $1 AND status = 'active'`,
        [email]
      );
      if (user) {
        const token = randomToken(32);
        const now = Date.now();
        await ctx.db.execute(
          `INSERT INTO verification_tokens (token_hash, user_id, purpose, expires_at, used_at, created_at)
           VALUES ($1, $2, 'password_reset', $3, NULL, $4)`,
          [sha256Hex(token), user.id, now + 15 * 60 * 1000, now]
        );
        await ctx.mailer.sendPasswordResetEmail(user.email, user.name, token);
        await ctx.audit.log({
          eventType: 'auth.password_reset.requested',
          actorUserId: user.id,
          ipAddress: ip,
        });
      }
    }

    return reply.send({
      message: 'If an account matches that email, a password reset link has been sent.',
    });
  });

  // Complete Password Reset
  app.post('/api/auth/reset-password', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const body = (req.body ?? {}) as { token?: string; newPassword?: string };
    if (!body.token || !body.newPassword) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const strengthErr = validatePasswordStrength(body.newPassword);
    if (strengthErr) {
      return reply.code(400).send({ error: 'weak_password', error_description: strengthErr });
    }

    const now = Date.now();
    const row = await ctx.db.queryOne<{ user_id: string }>(
      `UPDATE verification_tokens
       SET used_at = $1
       WHERE token_hash = $2 AND purpose = 'password_reset' AND used_at IS NULL AND expires_at > $3
       RETURNING user_id`,
      [now, sha256Hex(body.token), now]
    );
    if (!row) {
      return reply.code(400).send({
        error: 'invalid_or_expired_token',
        error_description: 'Reset link is invalid or has expired.',
      });
    }

    const newHash = await hashSecret(body.newPassword);
    await ctx.db.execute(
      `UPDATE users SET password_hash = $1, failed_login_attempts = 0, locked_until = NULL, updated_at = $2 WHERE id = $3`,
      [newHash, now, row.user_id]
    );
    await ctx.sessions.revokeAllUserSessions(row.user_id);
    await ctx.audit.log({
      eventType: 'auth.password_reset.completed',
      actorUserId: row.user_id,
      ipAddress: getClientIp(req),
    });
    return reply.send({ reset: true });
  });
}
