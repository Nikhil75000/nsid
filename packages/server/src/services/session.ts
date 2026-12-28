import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AppConfig } from '../config/env.js';
import { generateUuid, randomToken, sha256Hex } from '../crypto/encryption.js';
import type { DbAdapter } from '../db/types.js';
import { getClientIp } from '../middleware/security.js';

export const SESSION_COOKIE_NAME = 'nsid_sid';
export const BROWSER_SESSION_COOKIE_NAME = 'nsid_bid';
const SESSION_TTL_MS = 14 * 24 * 60 * 60 * 1000; // 14 days

export interface UserRow {
  id: string;
  email: string;
  username: string | null;
  password_hash: string;
  name: string;
  given_name: string | null;
  family_name: string | null;
  picture: string | null;
  phone_number: string | null;
  address_json: string | null;
  email_verified: number;
  phone_verified: number;
  role: 'user' | 'developer' | 'admin';
  status: 'active' | 'suspended';
  totp_secret_enc: string | null;
  totp_enabled: number;
  failed_login_attempts: number;
  locked_until: number | null;
  created_at: number;
  updated_at: number;
}

export interface ActiveSession {
  sessionId: string;
  browserSessionId: string;
  user: UserRow;
  authTime: number; // Unix seconds
  amr: string[];
  ipAddress: string | null;
  userAgent: string | null;
  createdAt: number;
  lastActiveAt: number;
  expiresAt: number;
}

export interface BrowserAccountSummary {
  sessionId: string;
  userId: string;
  email: string;
  name: string;
  picture: string | null;
  role: string;
  isCurrent: boolean;
  authTime: number;
}

export class SessionService {
  constructor(
    private readonly db: DbAdapter,
    private readonly config: AppConfig
  ) {}

  private cookieOpts(maxAgeSec: number) {
    return {
      path: '/',
      httpOnly: true,
      sameSite: 'lax' as const,
      secure: this.config.issuerUrl.startsWith('https://'),
      maxAge: maxAgeSec,
    };
  }

  async createSession(
    user: UserRow,
    amr: string[],
    req: FastifyRequest,
    reply: FastifyReply
  ): Promise<{ sessionId: string; browserSessionId: string; authTime: number }> {
    const existingBrowserId = req.cookies?.[BROWSER_SESSION_COOKIE_NAME];
    const browserSessionId =
      existingBrowserId && existingBrowserId.length >= 24 ? existingBrowserId : randomToken(24);

    // Revoke any previous session for the same user inside the same browser group (prevents duplicate entries in Account Chooser)
    const now = Date.now();
    await this.db.execute(
      `UPDATE sessions SET revoked_at = $1 WHERE browser_session_id = $2 AND user_id = $3 AND revoked_at IS NULL`,
      [now, browserSessionId, user.id]
    );

    const sessionId = generateUuid();
    const rawToken = randomToken(32);
    const tokenHash = sha256Hex(rawToken);
    const authTime = Math.floor(now / 1000);
    const expiresAt = now + SESSION_TTL_MS;

    await this.db.execute(
      `INSERT INTO sessions
       (id, browser_session_id, user_id, token_hash, auth_time, amr_json, ip_address, user_agent, expires_at, revoked_at, last_active_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10, $11)`,
      [
        sessionId,
        browserSessionId,
        user.id,
        tokenHash,
        authTime,
        JSON.stringify(amr),
        getClientIp(req),
        String(req.headers['user-agent'] ?? '').slice(0, 300),
        expiresAt,
        now,
        now,
      ]
    );

    const maxAgeSec = Math.floor(SESSION_TTL_MS / 1000);
    reply.setCookie(SESSION_COOKIE_NAME, rawToken, this.cookieOpts(maxAgeSec));
    reply.setCookie(BROWSER_SESSION_COOKIE_NAME, browserSessionId, this.cookieOpts(maxAgeSec));

    return { sessionId, browserSessionId, authTime };
  }

  async getActiveSession(req: FastifyRequest): Promise<ActiveSession | null> {
    const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
    if (!rawToken || rawToken.length < 24) {
      return null;
    }

    const tokenHash = sha256Hex(rawToken);
    const now = Date.now();

    const row = await this.db.queryOne<
      UserRow & {
        s_id: string;
        s_browser_session_id: string;
        s_auth_time: number;
        s_amr_json: string;
        s_ip_address: string | null;
        s_user_agent: string | null;
        s_expires_at: number;
        s_last_active_at: number;
        s_created_at: number;
      }
    >(
      `SELECT u.*,
              s.id as s_id,
              s.browser_session_id as s_browser_session_id,
              s.auth_time as s_auth_time,
              s.amr_json as s_amr_json,
              s.ip_address as s_ip_address,
              s.user_agent as s_user_agent,
              s.expires_at as s_expires_at,
              s.last_active_at as s_last_active_at,
              s.created_at as s_created_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2`,
      [tokenHash, now]
    );

    if (!row || row.status !== 'active') {
      return null;
    }

    // Throttle last_active_at writes to once per minute
    if (now - Number(row.s_last_active_at) > 60_000) {
      await this.db.execute(`UPDATE sessions SET last_active_at = $1 WHERE id = $2`, [
        now,
        row.s_id,
      ]);
    }

    const user: UserRow = {
      id: row.id,
      email: row.email,
      username: row.username,
      password_hash: row.password_hash,
      name: row.name,
      given_name: row.given_name,
      family_name: row.family_name,
      picture: row.picture,
      phone_number: row.phone_number,
      address_json: row.address_json,
      email_verified: Number(row.email_verified),
      phone_verified: Number(row.phone_verified),
      role: row.role,
      status: row.status,
      totp_secret_enc: row.totp_secret_enc,
      totp_enabled: Number(row.totp_enabled),
      failed_login_attempts: Number(row.failed_login_attempts),
      locked_until: row.locked_until ? Number(row.locked_until) : null,
      created_at: Number(row.created_at),
      updated_at: Number(row.updated_at),
    };

    return {
      sessionId: row.s_id,
      browserSessionId: row.s_browser_session_id,
      user,
      authTime: Number(row.s_auth_time),
      amr: JSON.parse(row.s_amr_json) as string[],
      ipAddress: row.s_ip_address,
      userAgent: row.s_user_agent,
      createdAt: Number(row.s_created_at),
      lastActiveAt: Number(row.s_last_active_at),
      expiresAt: Number(row.s_expires_at),
    };
  }

  async listBrowserAccounts(req: FastifyRequest): Promise<BrowserAccountSummary[]> {
    const browserSessionId = req.cookies?.[BROWSER_SESSION_COOKIE_NAME];
    if (!browserSessionId) return [];

    const active = await this.getActiveSession(req);
    const now = Date.now();
    const rows = await this.db.query<{
      session_id: string;
      user_id: string;
      email: string;
      name: string;
      picture: string | null;
      role: string;
      auth_time: number;
    }>(
      `SELECT s.id as session_id, u.id as user_id, u.email, u.name, u.picture, u.role, s.auth_time
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.browser_session_id = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 AND u.status = 'active'
       ORDER BY s.last_active_at DESC`,
      [browserSessionId, now]
    );

    return rows.map((r) => ({
      sessionId: r.session_id,
      userId: r.user_id,
      email: r.email,
      name: r.name,
      picture: r.picture,
      role: r.role,
      isCurrent: active?.sessionId === r.session_id,
      authTime: Number(r.auth_time),
    }));
  }

  /**
   * Google-style account switching within the same browser session group.
   * Rotates the session token to avoid exposing stored session hashes.
   */
  async switchBrowserAccount(
    req: FastifyRequest,
    reply: FastifyReply,
    targetUserId: string
  ): Promise<boolean> {
    const browserSessionId = req.cookies?.[BROWSER_SESSION_COOKIE_NAME];
    if (!browserSessionId) return false;

    const now = Date.now();
    const existing = await this.db.queryOne<{ id: string; expires_at: number }>(
      `SELECT s.id, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.browser_session_id = $1 AND s.user_id = $2 AND s.revoked_at IS NULL AND s.expires_at > $3 AND u.status = 'active'`,
      [browserSessionId, targetUserId, now]
    );

    if (!existing) return false;

    const newRawToken = randomToken(32);
    const newHash = sha256Hex(newRawToken);
    await this.db.execute(
      `UPDATE sessions SET token_hash = $1, last_active_at = $2 WHERE id = $3`,
      [newHash, now, existing.id]
    );

    const remainingSec = Math.max(60, Math.floor((Number(existing.expires_at) - now) / 1000));
    reply.setCookie(SESSION_COOKIE_NAME, newRawToken, this.cookieOpts(remainingSec));
    return true;
  }

  async revokeSessionById(sessionId: string, userId?: string): Promise<void> {
    const now = Date.now();
    if (userId) {
      await this.db.execute(
        `UPDATE sessions SET revoked_at = $1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL`,
        [now, sessionId, userId]
      );
    } else {
      await this.db.execute(
        `UPDATE sessions SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL`,
        [now, sessionId]
      );
    }
  }

  async revokeCurrentSession(req: FastifyRequest, reply: FastifyReply): Promise<void> {
    const active = await this.getActiveSession(req);
    if (active) {
      await this.revokeSessionById(active.sessionId);
    }
    reply.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
  }

  async revokeAllBrowserSessions(req: FastifyRequest, reply: FastifyReply): Promise<void> {
    const browserSessionId = req.cookies?.[BROWSER_SESSION_COOKIE_NAME];
    if (browserSessionId) {
      await this.db.execute(
        `UPDATE sessions SET revoked_at = $1 WHERE browser_session_id = $2 AND revoked_at IS NULL`,
        [Date.now(), browserSessionId]
      );
    }
    reply.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    reply.clearCookie(BROWSER_SESSION_COOKIE_NAME, { path: '/' });
  }

  async revokeAllUserSessions(userId: string, exceptSessionId?: string): Promise<void> {
    const now = Date.now();
    if (exceptSessionId) {
      await this.db.execute(
        `UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND id != $3 AND revoked_at IS NULL`,
        [now, userId, exceptSessionId]
      );
    } else {
      await this.db.execute(
        `UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`,
        [now, userId]
      );
    }
  }

  async listUserSessions(userId: string, currentSessionId?: string) {
    const now = Date.now();
    const rows = await this.db.query<{
      id: string;
      ip_address: string | null;
      user_agent: string | null;
      auth_time: number;
      amr_json: string;
      last_active_at: number;
      created_at: number;
      expires_at: number;
    }>(
      `SELECT id, ip_address, user_agent, auth_time, amr_json, last_active_at, created_at, expires_at
       FROM sessions
       WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
       ORDER BY last_active_at DESC`,
      [userId, now]
    );
    return rows.map((r) => ({
      id: r.id,
      ipAddress: r.ip_address,
      userAgent: r.user_agent,
      authTime: Number(r.auth_time),
      amr: JSON.parse(r.amr_json) as string[],
      lastActiveAt: Number(r.last_active_at),
      createdAt: Number(r.created_at),
      expiresAt: Number(r.expires_at),
      isCurrent: r.id === currentSessionId,
    }));
  }
}
