import crypto from 'node:crypto';
import type { AppConfig } from '../config/env.js';
import {
  computeAtHash,
  computePairwiseSub,
  generateUuid,
  randomToken,
  sha256Hex,
} from '../crypto/encryption.js';
import type { JwksManager } from '../crypto/jwks.js';
import { verifyPkce } from '../crypto/pkce.js';
import type { DbAdapter } from '../db/types.js';
import type { AuditService } from './audit.js';
import type { OAuthClient } from './clients.js';
import type { UserRow } from './session.js';

export const STANDARD_SCOPES: Record<string, { title: string; description: string }> = {
  openid: {
    title: 'Verify your identity',
    description: 'Allows the app to confirm your unique NSID account identifier.',
  },
  profile: {
    title: 'View your basic profile',
    description: 'Access your display name, username, and profile picture.',
  },
  email: {
    title: 'View your email address',
    description: 'Access your email address and verification status.',
  },
  phone: {
    title: 'View your phone number',
    description: 'Access your phone number and verification status.',
  },
  address: {
    title: 'View your address',
    description: 'Access your saved postal address details.',
  },
  offline_access: {
    title: 'Maintain offline access',
    description: 'Allow the app to refresh your session while you are not actively using it.',
  },
};

export function describeScope(scope: string): { scope: string; title: string; description: string } {
  const std = STANDARD_SCOPES[scope];
  if (std) return { scope, ...std };
  return {
    scope,
    title: `Custom permission: ${scope}`,
    description: `Grants application-specific scope "${scope}".`,
  };
}

export interface AccessTokenPayload {
  [key: string]: unknown;
  sub: string;
  aud: string | string[];
  iss: string;
  jti: string;
  client_id: string;
  scope: string;
  grant_id?: string;
  token_use: 'access';
  exp: number;
  iat: number;
}

export class OidcService {
  constructor(
    private readonly db: DbAdapter,
    private readonly jwks: JwksManager,
    private readonly audit: AuditService,
    private readonly config: AppConfig
  ) {}

  getDiscoveryDocument() {
    const iss = this.config.issuerUrl;
    return {
      issuer: iss,
      authorization_endpoint: `${iss}/oauth2/authorize`,
      token_endpoint: `${iss}/oauth2/token`,
      userinfo_endpoint: `${iss}/oauth2/userinfo`,
      jwks_uri: `${iss}/oauth2/jwks.json`,
      revocation_endpoint: `${iss}/oauth2/revoke`,
      introspection_endpoint: `${iss}/oauth2/introspect`,
      end_session_endpoint: `${iss}/oauth2/logout`,
      pushed_authorization_request_endpoint: `${iss}/oauth2/par`,
      device_authorization_endpoint: `${iss}/oauth2/device_authorization`,
      ...(this.config.allowDynamicClientRegistration
        ? { registration_endpoint: `${iss}/oauth2/register` }
        : {}),
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: [
        'authorization_code',
        'refresh_token',
        'client_credentials',
        'urn:ietf:params:oauth:grant-type:device_code',
      ],
      subject_types_supported: ['public', 'pairwise'],
      id_token_signing_alg_values_supported: ['RS256', 'ES256'],
      scopes_supported: ['openid', 'profile', 'email', 'phone', 'address', 'offline_access'],
      token_endpoint_auth_methods_supported: [
        'client_secret_basic',
        'client_secret_post',
        'none',
      ],
      revocation_endpoint_auth_methods_supported: [
        'client_secret_basic',
        'client_secret_post',
        'none',
      ],
      introspection_endpoint_auth_methods_supported: [
        'client_secret_basic',
        'client_secret_post',
      ],
      code_challenge_methods_supported: ['S256'],
      claims_supported: [
        'sub',
        'iss',
        'aud',
        'exp',
        'iat',
        'auth_time',
        'nonce',
        'amr',
        'azp',
        'at_hash',
        'name',
        'given_name',
        'family_name',
        'preferred_username',
        'picture',
        'updated_at',
        'email',
        'email_verified',
        'phone_number',
        'phone_number_verified',
        'address',
      ],
      claims_parameter_supported: false,
      request_parameter_supported: false,
      request_uri_parameter_supported: true,
      require_pushed_authorization_requests: false,
    };
  }

  resolveSubject(user: UserRow, client: OAuthClient): string {
    if (client.subjectType === 'pairwise') {
      let sector = client.clientId;
      if (client.redirectUris[0]) {
        try {
          sector = new URL(client.redirectUris[0]).host;
        } catch {
          sector = client.clientId;
        }
      }
      return computePairwiseSub(user.id, sector, this.config.masterEncryptionKey);
    }
    return user.id;
  }

  buildUserClaims(user: UserRow, client: OAuthClient, scopes: string[]): Record<string, unknown> {
    const scopeSet = new Set(scopes);
    const claims: Record<string, unknown> = {
      sub: this.resolveSubject(user, client),
    };

    if (scopeSet.has('profile')) {
      claims.name = user.name;
      if (user.given_name) claims.given_name = user.given_name;
      if (user.family_name) claims.family_name = user.family_name;
      if (user.username) claims.preferred_username = user.username;
      if (user.picture) claims.picture = user.picture;
      claims.updated_at = Math.floor(Number(user.updated_at) / 1000);
    }

    if (scopeSet.has('email')) {
      claims.email = user.email;
      claims.email_verified = Number(user.email_verified) === 1;
    }

    if (scopeSet.has('phone') && user.phone_number) {
      claims.phone_number = user.phone_number;
      claims.phone_number_verified = Number(user.phone_verified) === 1;
    }

    if (scopeSet.has('address') && user.address_json) {
      try {
        claims.address = JSON.parse(user.address_json);
      } catch {
        // Ignore malformed address JSON
      }
    }

    return claims;
  }

  async hasConsent(userId: string, clientId: string, requestedScopes: string[]): Promise<boolean> {
    const row = await this.db.queryOne<{ scopes_json: string }>(
      `SELECT scopes_json FROM user_consents WHERE user_id = $1 AND client_id = $2`,
      [userId, clientId]
    );
    if (!row) return false;
    const granted = new Set(JSON.parse(row.scopes_json) as string[]);
    return requestedScopes.every((s) => granted.has(s));
  }

  async saveConsent(userId: string, clientId: string, scopes: string[]): Promise<void> {
    const now = Date.now();
    const existing = await this.db.queryOne<{ id: string; scopes_json: string }>(
      `SELECT id, scopes_json FROM user_consents WHERE user_id = $1 AND client_id = $2`,
      [userId, clientId]
    );
    if (existing) {
      const merged = Array.from(
        new Set([...(JSON.parse(existing.scopes_json) as string[]), ...scopes])
      );
      await this.db.execute(
        `UPDATE user_consents SET scopes_json = $1, updated_at = $2 WHERE id = $3`,
        [JSON.stringify(merged), now, existing.id]
      );
    } else {
      await this.db.execute(
        `INSERT INTO user_consents (id, user_id, client_id, scopes_json, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [generateUuid(), userId, clientId, JSON.stringify(Array.from(new Set(scopes))), now, now]
      );
    }
  }

  async createParRequest(clientId: string, params: Record<string, string>): Promise<{ requestUri: string; expiresIn: number }> {
    const requestUri = `urn:ietf:params:oauth:request_uri:${randomToken(24)}`;
    const expiresIn = 60;
    const now = Date.now();
    await this.db.execute(
      `INSERT INTO par_requests (request_uri, client_id, params_json, expires_at, used_at, created_at)
       VALUES ($1, $2, $3, $4, NULL, $5)`,
      [requestUri, clientId, JSON.stringify(params), now + expiresIn * 1000, now]
    );
    return { requestUri, expiresIn };
  }

  async consumeParRequest(requestUri: string, clientId: string): Promise<Record<string, string> | null> {
    const now = Date.now();
    const row = await this.db.queryOne<{ params_json: string }>(
      `UPDATE par_requests
       SET used_at = $1
       WHERE request_uri = $2 AND client_id = $3 AND used_at IS NULL AND expires_at > $4
       RETURNING params_json`,
      [now, requestUri, clientId, now]
    );
    if (!row) return null;
    return JSON.parse(row.params_json) as Record<string, string>;
  }

  async issueAuthorizationCode(input: {
    clientId: string;
    userId: string;
    redirectUri: string;
    scope: string;
    codeChallenge?: string | null;
    codeChallengeMethod?: string | null;
    nonce?: string | null;
    authTime: number;
    amr: string[];
  }): Promise<string> {
    const code = randomToken(32);
    const codeHash = sha256Hex(code);
    const grantId = generateUuid();
    const now = Date.now();
    const expiresAt = now + 60_000; // Strictly 60 seconds per OAuth 2.1 recommendation

    await this.db.execute(
      `INSERT INTO authorization_codes (
        code_hash, grant_id, client_id, user_id, redirect_uri, scope,
        code_challenge, code_challenge_method, nonce, auth_time, amr_json,
        expires_at, used_at, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULL, $13)`,
      [
        codeHash,
        grantId,
        input.clientId,
        input.userId,
        input.redirectUri,
        input.scope,
        input.codeChallenge ?? null,
        input.codeChallengeMethod ?? null,
        input.nonce ?? null,
        input.authTime,
        JSON.stringify(input.amr),
        expiresAt,
        now,
      ]
    );

    return code;
  }

  /**
   * Revokes an entire authorization grant: all refresh tokens + marks grant_id revoked for immediate JWT access token invalidation.
   */
  async revokeGrant(grantId: string, userId?: string | null, clientId?: string | null): Promise<void> {
    const now = Date.now();
    await this.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE refresh_tokens SET status = 'revoked' WHERE grant_id = $1 AND status != 'revoked'`,
        [grantId]
      );
      await tx.execute(
        `INSERT INTO revoked_access_tokens (jti, grant_id, user_id, client_id, expires_at, revoked_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (jti) DO NOTHING`,
        [`grant:${grantId}`, grantId, userId ?? null, clientId ?? null, now + 86_400_000, now]
      );
    });
  }

  async revokeRefreshFamily(familyId: string, grantId: string, userId: string, clientId: string): Promise<void> {
    const now = Date.now();
    await this.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE refresh_tokens SET status = 'revoked' WHERE family_id = $1`,
        [familyId]
      );
      await tx.execute(
        `INSERT INTO revoked_access_tokens (jti, grant_id, user_id, client_id, expires_at, revoked_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (jti) DO NOTHING`,
        [`grant:${grantId}`, grantId, userId, clientId, now + 86_400_000, now]
      );
    });
  }

  async revokeUserClientAccess(userId: string, clientId: string): Promise<void> {
    const now = Date.now();
    const grants = await this.db.query<{ grant_id: string }>(
      `SELECT DISTINCT grant_id FROM refresh_tokens WHERE user_id = $1 AND client_id = $2`,
      [userId, clientId]
    );
    await this.db.transaction(async (tx) => {
      await tx.execute(`DELETE FROM user_consents WHERE user_id = $1 AND client_id = $2`, [
        userId,
        clientId,
      ]);
      await tx.execute(
        `UPDATE refresh_tokens SET status = 'revoked' WHERE user_id = $1 AND client_id = $2`,
        [userId, clientId]
      );
      for (const g of grants) {
        await tx.execute(
          `INSERT INTO revoked_access_tokens (jti, grant_id, user_id, client_id, expires_at, revoked_at)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (jti) DO NOTHING`,
          [`grant:${g.grant_id}`, g.grant_id, userId, clientId, now + 86_400_000, now]
        );
      }
      // Also record user+client cutoff marker for grants without refresh tokens
      await tx.execute(
        `INSERT INTO revoked_access_tokens (jti, grant_id, user_id, client_id, expires_at, revoked_at)
         VALUES ($1, NULL, $2, $3, $4, $5)
         ON CONFLICT (jti) DO UPDATE SET revoked_at = $5, expires_at = $4`,
        [`uc:${userId}:${clientId}`, userId, clientId, now + 86_400_000, now]
      );
    });
  }

  async issueTokenBundle(input: {
    client: OAuthClient;
    user: UserRow;
    scopes: string[];
    grantId: string;
    authTime: number;
    amr: string[];
    nonce?: string | null;
    issueRefreshToken: boolean;
    existingFamilyId?: string;
  }) {
    const scopeStr = input.scopes.join(' ');
    const sub = this.resolveSubject(input.user, input.client);
    const accessJti = generateUuid();

    const accessToken = await this.jwks.signJwt(
      {
        client_id: input.client.clientId,
        scope: scopeStr,
        grant_id: input.grantId,
        token_use: 'access',
      },
      {
        subject: sub,
        audience: [input.client.clientId, `${this.config.issuerUrl}/oauth2/userinfo`],
        expiresInSeconds: input.client.accessTokenTtl,
        jti: accessJti,
        typ: 'at+jwt',
      }
    );

    const response: Record<string, unknown> = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: input.client.accessTokenTtl,
      scope: scopeStr,
    };

    if (input.scopes.includes('openid')) {
      const claims = this.buildUserClaims(input.user, input.client, input.scopes);
      delete claims.sub;
      const idToken = await this.jwks.signJwt(
        {
          ...claims,
          azp: input.client.clientId,
          auth_time: input.authTime,
          amr: input.amr,
          at_hash: computeAtHash(accessToken),
          ...(input.nonce ? { nonce: input.nonce } : {}),
        },
        {
          subject: sub,
          audience: input.client.clientId,
          expiresInSeconds: input.client.idTokenTtl,
          jti: generateUuid(),
          typ: 'JWT',
        }
      );
      response.id_token = idToken;
    }

    if (
      input.issueRefreshToken &&
      input.client.grantTypes.includes('refresh_token') &&
      input.scopes.includes('offline_access')
    ) {
      const refreshId = generateUuid();
      const rawRefresh = `nsid_rt_${randomToken(36)}`;
      const familyId = input.existingFamilyId ?? generateUuid();
      const now = Date.now();
      await this.db.execute(
        `INSERT INTO refresh_tokens (
          id, token_hash, family_id, grant_id, client_id, user_id, scope,
          auth_time, amr_json, status, replaced_by_id, expires_at, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', NULL, $10, $11)`,
        [
          refreshId,
          sha256Hex(rawRefresh),
          familyId,
          input.grantId,
          input.client.clientId,
          input.user.id,
          scopeStr,
          input.authTime,
          JSON.stringify(input.amr),
          now + input.client.refreshTokenTtl * 1000,
          now,
        ]
      );
      response.refresh_token = rawRefresh;
      return { response, refreshId };
    }

    return { response, refreshId: null };
  }

  async exchangeAuthorizationCode(input: {
    client: OAuthClient;
    code: string;
    redirectUri: string;
    codeVerifier?: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; error: string; description: string }> {
    const codeHash = sha256Hex(input.code);
    const now = Date.now();

    const row = await this.db.queryOne<{
      code_hash: string;
      grant_id: string;
      client_id: string;
      user_id: string;
      redirect_uri: string;
      scope: string;
      code_challenge: string | null;
      code_challenge_method: string | null;
      nonce: string | null;
      auth_time: number;
      amr_json: string;
      expires_at: number;
      used_at: number | null;
    }>(`SELECT * FROM authorization_codes WHERE code_hash = $1`, [codeHash]);

    if (!row) {
      return { ok: false, error: 'invalid_grant', description: 'Invalid authorization code.' };
    }

    // RFC 6749 §4.1.2: Authorization code replay detection — revoke all tokens issued under this grant!
    if (row.used_at !== null) {
      await this.revokeGrant(row.grant_id, row.user_id, row.client_id);
      await this.audit.log({
        eventType: 'oauth.code.replay_attack',
        severity: 'critical',
        actorUserId: row.user_id,
        clientId: row.client_id,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
        metadata: { grantId: row.grant_id },
      });
      return {
        ok: false,
        error: 'invalid_grant',
        description: 'Authorization code already used. Associated tokens have been revoked.',
      };
    }

    // Atomically mark used to prevent race conditions under concurrent load-balanced requests
    const consumed = await this.db.execute(
      `UPDATE authorization_codes SET used_at = $1 WHERE code_hash = $2 AND used_at IS NULL`,
      [now, codeHash]
    );
    if (consumed.rowCount === 0) {
      await this.revokeGrant(row.grant_id, row.user_id, row.client_id);
      return {
        ok: false,
        error: 'invalid_grant',
        description: 'Authorization code already consumed.',
      };
    }

    if (Number(row.expires_at) <= now) {
      return { ok: false, error: 'invalid_grant', description: 'Authorization code has expired.' };
    }
    if (row.client_id !== input.client.clientId) {
      return { ok: false, error: 'invalid_grant', description: 'Authorization code belongs to another client.' };
    }
    if (row.redirect_uri !== input.redirectUri) {
      return { ok: false, error: 'invalid_grant', description: 'redirect_uri mismatch.' };
    }

    // Enforce PKCE whenever code_challenge was supplied OR required by client
    if (row.code_challenge || input.client.requirePkce) {
      if (!row.code_challenge || !verifyPkce(input.codeVerifier, row.code_challenge, row.code_challenge_method)) {
        return { ok: false, error: 'invalid_grant', description: 'Invalid PKCE code_verifier.' };
      }
    }

    const user = await this.db.queryOne<UserRow>(
      `SELECT * FROM users WHERE id = $1 AND status = 'active'`,
      [row.user_id]
    );
    if (!user) {
      return { ok: false, error: 'invalid_grant', description: 'User account is unavailable.' };
    }

    const scopes = row.scope.split(/\s+/).filter(Boolean);
    const { response } = await this.issueTokenBundle({
      client: input.client,
      user,
      scopes,
      grantId: row.grant_id,
      authTime: Number(row.auth_time),
      amr: JSON.parse(row.amr_json) as string[],
      nonce: row.nonce,
      issueRefreshToken: true,
    });

    await this.audit.log({
      eventType: 'oauth.token.issued',
      actorUserId: user.id,
      clientId: input.client.clientId,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { grantType: 'authorization_code', scope: row.scope },
    });

    return { ok: true, data: response };
  }

  async exchangeRefreshToken(input: {
    client: OAuthClient;
    refreshToken: string;
    requestedScope?: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; error: string; description: string }> {
    const tokenHash = sha256Hex(input.refreshToken);
    const now = Date.now();

    const row = await this.db.queryOne<{
      id: string;
      family_id: string;
      grant_id: string;
      client_id: string;
      user_id: string;
      scope: string;
      auth_time: number;
      amr_json: string;
      status: 'active' | 'rotated' | 'revoked';
      expires_at: number;
    }>(`SELECT * FROM refresh_tokens WHERE token_hash = $1`, [tokenHash]);

    if (!row) {
      return { ok: false, error: 'invalid_grant', description: 'Invalid refresh token.' };
    }

    if (row.client_id !== input.client.clientId) {
      return { ok: false, error: 'invalid_grant', description: 'Refresh token does not belong to this client.' };
    }

    // Refresh Token Reuse Detection: if already rotated or revoked, revoke the ENTIRE family immediately!
    if (row.status !== 'active') {
      await this.revokeRefreshFamily(row.family_id, row.grant_id, row.user_id, row.client_id);
      await this.audit.log({
        eventType: 'oauth.refresh.reuse_attack',
        severity: 'critical',
        actorUserId: row.user_id,
        clientId: row.client_id,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
        metadata: { familyId: row.family_id, grantId: row.grant_id, status: row.status },
      });
      return {
        ok: false,
        error: 'invalid_grant',
        description: 'Refresh token reuse detected. Token family has been revoked.',
      };
    }

    if (Number(row.expires_at) <= now) {
      await this.db.execute(`UPDATE refresh_tokens SET status = 'revoked' WHERE id = $1`, [row.id]);
      return { ok: false, error: 'invalid_grant', description: 'Refresh token has expired.' };
    }

    // Atomic state transition active -> rotated
    const updated = await this.db.execute(
      `UPDATE refresh_tokens SET status = 'rotated' WHERE id = $1 AND status = 'active'`,
      [row.id]
    );
    if (updated.rowCount === 0) {
      await this.revokeRefreshFamily(row.family_id, row.grant_id, row.user_id, row.client_id);
      return {
        ok: false,
        error: 'invalid_grant',
        description: 'Concurrent refresh token reuse detected. Token family revoked.',
      };
    }

    const user = await this.db.queryOne<UserRow>(
      `SELECT * FROM users WHERE id = $1 AND status = 'active'`,
      [row.user_id]
    );
    if (!user) {
      return { ok: false, error: 'invalid_grant', description: 'User account is unavailable.' };
    }

    const originalScopes = row.scope.split(/\s+/).filter(Boolean);
    let finalScopes = originalScopes;
    if (input.requestedScope) {
      const requested = input.requestedScope.split(/\s+/).filter(Boolean);
      const originalSet = new Set(originalScopes);
      if (!requested.every((s) => originalSet.has(s))) {
        return {
          ok: false,
          error: 'invalid_scope',
          description: 'Requested scope exceeds originally granted scope.',
        };
      }
      finalScopes = requested;
    }

    const { response, refreshId } = await this.issueTokenBundle({
      client: input.client,
      user,
      scopes: finalScopes,
      grantId: row.grant_id,
      authTime: Number(row.auth_time),
      amr: JSON.parse(row.amr_json) as string[],
      issueRefreshToken: true,
      existingFamilyId: row.family_id,
    });

    if (refreshId) {
      await this.db.execute(`UPDATE refresh_tokens SET replaced_by_id = $1 WHERE id = $2`, [
        refreshId,
        row.id,
      ]);
    }

    await this.audit.log({
      eventType: 'oauth.token.refreshed',
      actorUserId: user.id,
      clientId: input.client.clientId,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { familyId: row.family_id },
    });

    return { ok: true, data: response };
  }

  async issueClientCredentialsToken(
    client: OAuthClient,
    requestedScope: string | undefined,
    ipAddress: string,
    userAgent: string
  ): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; error: string; description: string }> {
    if (client.isPublic || !client.grantTypes.includes('client_credentials')) {
      return {
        ok: false,
        error: 'unauthorized_client',
        description: 'Client is not authorized for client_credentials grant.',
      };
    }

    const requested = requestedScope
      ? requestedScope.split(/\s+/).filter(Boolean)
      : client.allowedScopes;
    const allowedSet = new Set(client.allowedScopes);
    if (!requested.every((s) => allowedSet.has(s))) {
      return { ok: false, error: 'invalid_scope', description: 'One or more scopes are not allowed for this client.' };
    }

    const scopeStr = requested.join(' ');
    const accessToken = await this.jwks.signJwt(
      {
        client_id: client.clientId,
        scope: scopeStr,
        token_use: 'access',
      },
      {
        subject: client.clientId,
        audience: client.clientId,
        expiresInSeconds: client.accessTokenTtl,
        jti: generateUuid(),
        typ: 'at+jwt',
      }
    );

    await this.audit.log({
      eventType: 'oauth.token.issued',
      clientId: client.clientId,
      ipAddress,
      userAgent,
      metadata: { grantType: 'client_credentials', scope: scopeStr },
    });

    return {
      ok: true,
      data: {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: client.accessTokenTtl,
        scope: scopeStr,
      },
    };
  }

  async createDeviceAuthorization(client: OAuthClient, scopes: string[]) {
    const deviceCode = randomToken(32);
    const chars = 'BCDFGHJKLMNPQRSTVWXZ';
    const bytes = crypto.randomBytes(8);
    let rawCode = '';
    for (let i = 0; i < 8; i++) {
      rawCode += chars[bytes[i] % chars.length];
    }
    const userCode = `${rawCode.slice(0, 4)}-${rawCode.slice(4)}`;
    const now = Date.now();
    const expiresIn = 600;

    await this.db.execute(
      `INSERT INTO device_codes (
        device_code_hash, user_code, client_id, scope, user_id, status,
        interval_sec, last_polled_at, expires_at, created_at
      ) VALUES ($1, $2, $3, $4, NULL, 'pending', 5, NULL, $5, $6)`,
      [sha256Hex(deviceCode), userCode, client.clientId, scopes.join(' '), now + expiresIn * 1000, now]
    );

    return {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: `${this.config.issuerUrl}/device`,
      verification_uri_complete: `${this.config.issuerUrl}/device?user_code=${encodeURIComponent(userCode)}`,
      expires_in: expiresIn,
      interval: 5,
    };
  }

  async exchangeDeviceCode(input: {
    client: OAuthClient;
    deviceCode: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; error: string; description: string }> {
    const hash = sha256Hex(input.deviceCode);
    const now = Date.now();
    const row = await this.db.queryOne<{
      device_code_hash: string;
      client_id: string;
      scope: string;
      user_id: string | null;
      status: 'pending' | 'approved' | 'denied' | 'consumed';
      interval_sec: number;
      last_polled_at: number | null;
      expires_at: number;
    }>(`SELECT * FROM device_codes WHERE device_code_hash = $1`, [hash]);

    if (!row || row.client_id !== input.client.clientId) {
      return { ok: false, error: 'invalid_grant', description: 'Unknown device code.' };
    }
    if (Number(row.expires_at) <= now) {
      return { ok: false, error: 'expired_token', description: 'Device code has expired.' };
    }
    if (row.status === 'consumed') {
      return { ok: false, error: 'invalid_grant', description: 'Device code already used.' };
    }
    if (row.status === 'denied') {
      return { ok: false, error: 'access_denied', description: 'User denied device authorization.' };
    }

    if (row.status === 'pending') {
      if (row.last_polled_at && now - Number(row.last_polled_at) < Number(row.interval_sec) * 1000) {
        await this.db.execute(
          `UPDATE device_codes SET interval_sec = interval_sec + 5, last_polled_at = $1 WHERE device_code_hash = $2`,
          [now, hash]
        );
        return { ok: false, error: 'slow_down', description: 'Polling too frequently.' };
      }
      await this.db.execute(`UPDATE device_codes SET last_polled_at = $1 WHERE device_code_hash = $2`, [
        now,
        hash,
      ]);
      return { ok: false, error: 'authorization_pending', description: 'User has not yet authorized the device.' };
    }

    // Approved -> consume atomically
    const consumed = await this.db.execute(
      `UPDATE device_codes SET status = 'consumed' WHERE device_code_hash = $1 AND status = 'approved'`,
      [hash]
    );
    if (consumed.rowCount === 0 || !row.user_id) {
      return { ok: false, error: 'invalid_grant', description: 'Device code cannot be consumed.' };
    }

    const user = await this.db.queryOne<UserRow>(
      `SELECT * FROM users WHERE id = $1 AND status = 'active'`,
      [row.user_id]
    );
    if (!user) {
      return { ok: false, error: 'invalid_grant', description: 'User account unavailable.' };
    }

    const scopes = row.scope.split(/\s+/).filter(Boolean);
    const { response } = await this.issueTokenBundle({
      client: input.client,
      user,
      scopes,
      grantId: generateUuid(),
      authTime: Math.floor(now / 1000),
      amr: ['pwd'],
      issueRefreshToken: true,
    });

    await this.audit.log({
      eventType: 'oauth.token.issued',
      actorUserId: user.id,
      clientId: input.client.clientId,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { grantType: 'device_code', scope: row.scope },
    });

    return { ok: true, data: response };
  }

  async verifyAccessToken(token: string): Promise<AccessTokenPayload | null> {
    try {
      const { payload } = await this.jwks.verifyJwt<AccessTokenPayload>(token);
      if (payload.token_use !== 'access' || !payload.jti || !payload.client_id) {
        return null;
      }

      // Check direct JTI revocation, grant-level revocation, and user+client cutoff revocation
      const jtiCandidates = [payload.jti];
      if (payload.grant_id) {
        jtiCandidates.push(`grant:${payload.grant_id}`);
      }
      const revoked = await this.db.queryOne<{ jti: string; revoked_at: number }>(
        `SELECT jti, revoked_at FROM revoked_access_tokens WHERE jti = $1 OR jti = $2`,
        [jtiCandidates[0], jtiCandidates[1] ?? jtiCandidates[0]]
      );
      if (revoked) return null;

      // Also check user+client revocation timestamp vs token iat
      const ucRevoked = await this.db.queryOne<{ revoked_at: number }>(
        `SELECT revoked_at FROM revoked_access_tokens WHERE jti = $1`,
        [`uc:${payload.sub}:${payload.client_id}`]
      );
      if (ucRevoked && Math.floor(Number(ucRevoked.revoked_at) / 1000) >= Number(payload.iat)) {
        return null;
      }

      return payload;
    } catch {
      return null;
    }
  }

  async revokeToken(token: string, clientId?: string): Promise<void> {
    const now = Date.now();
    // Try refresh token first
    const rtHash = sha256Hex(token);
    const rt = await this.db.queryOne<{
      family_id: string;
      grant_id: string;
      user_id: string;
      client_id: string;
    }>(`SELECT family_id, grant_id, user_id, client_id FROM refresh_tokens WHERE token_hash = $1`, [
      rtHash,
    ]);

    if (rt) {
      if (!clientId || rt.client_id === clientId) {
        await this.revokeRefreshFamily(rt.family_id, rt.grant_id, rt.user_id, rt.client_id);
      }
      return;
    }

    // Try JWT access token
    try {
      const { payload } = await this.jwks.verifyJwt<AccessTokenPayload>(token, {
        ignoreExpiration: true,
      });
      if (payload.jti && (!clientId || payload.client_id === clientId)) {
        await this.db.execute(
          `INSERT INTO revoked_access_tokens (jti, grant_id, user_id, client_id, expires_at, revoked_at)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (jti) DO NOTHING`,
          [
            payload.jti,
            payload.grant_id ?? null,
            payload.sub ?? null,
            payload.client_id ?? null,
            (Number(payload.exp) || Math.floor(now / 1000) + 3600) * 1000,
            now,
          ]
        );
      }
    } catch {
      // RFC 7009 §2.2: invalid tokens silently succeed
    }
  }
}
