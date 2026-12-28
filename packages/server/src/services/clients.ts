import type { FastifyRequest } from 'fastify';
import type { AppConfig } from '../config/env.js';
import { generatePrefixedId, generateUuid } from '../crypto/encryption.js';
import { hashSecret, verifySecret } from '../crypto/passwords.js';
import type { DbAdapter } from '../db/types.js';

export type ClientType = 'web' | 'spa' | 'native' | 'm2m' | 'device';
export type SubjectType = 'public' | 'pairwise';

export interface OAuthClientRow {
  id: string;
  client_id: string;
  owner_user_id: string;
  name: string;
  description: string;
  client_type: ClientType;
  logo_url: string | null;
  homepage_url: string | null;
  privacy_url: string | null;
  tos_url: string | null;
  redirect_uris_json: string;
  post_logout_redirect_uris_json: string;
  grant_types_json: string;
  allowed_scopes_json: string;
  subject_type: SubjectType;
  require_pkce: number;
  is_trusted_first_party: number;
  is_verified: number;
  status: 'active' | 'suspended';
  access_token_ttl: number;
  id_token_ttl: number;
  refresh_token_ttl: number;
  created_at: number;
  updated_at: number;
}

export interface OAuthClient {
  id: string;
  clientId: string;
  ownerUserId: string;
  name: string;
  description: string;
  clientType: ClientType;
  isPublic: boolean;
  logoUrl: string | null;
  homepageUrl: string | null;
  privacyUrl: string | null;
  tosUrl: string | null;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  grantTypes: string[];
  allowedScopes: string[];
  subjectType: SubjectType;
  requirePkce: boolean;
  isTrustedFirstParty: boolean;
  isVerified: boolean;
  status: 'active' | 'suspended';
  accessTokenTtl: number;
  idTokenTtl: number;
  refreshTokenTtl: number;
  createdAt: number;
  updatedAt: number;
}

export interface ClientSecretMetadata {
  id: string;
  clientId: string;
  label: string;
  secretPrefix: string;
  status: 'active' | 'revoked';
  lastUsedAt: number | null;
  createdAt: number;
  revokedAt: number | null;
}

export const PUBLIC_CLIENT_TYPES: ClientType[] = ['spa', 'native', 'device'];

export function isPublicClientType(type: ClientType): boolean {
  return PUBLIC_CLIENT_TYPES.includes(type);
}

export function validateRedirectUri(
  uri: string,
  clientType: ClientType,
  requireHttps: boolean
): string | null {
  if (!uri || uri.length > 2048) return 'Redirect URI is empty or too long.';
  if (uri.includes('*') || uri.includes('#')) {
    return 'Redirect URI must not contain wildcards (*) or fragments (#).';
  }
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return `Invalid URI syntax: ${uri}`;
  }

  if (parsed.pathname.includes('..')) {
    return 'Redirect URI must not contain path traversal segments (..).';
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme === 'javascript:' || scheme === 'data:' || scheme === 'vbscript:') {
    return `Forbidden URI scheme: ${scheme}`;
  }

  const isLoopback =
    parsed.hostname === 'localhost' ||
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === '[::1]';

  if (clientType === 'native') {
    // RFC 8252 allows private-use custom URI schemes (e.g., com.example.app:/callback) or http loopback or https
    if (scheme !== 'https:' && !(scheme === 'http:' && isLoopback) && !/^[a-z][a-z0-9+.-]*:$/.test(scheme)) {
      return `Unsupported native redirect URI scheme: ${scheme}`;
    }
    return null;
  }

  if (scheme !== 'https:' && scheme !== 'http:') {
    return `Web/SPA redirect URIs must use https or http: ${uri}`;
  }
  if (scheme === 'http:' && !isLoopback && requireHttps) {
    return `Production redirect URIs must use https (except localhost loopback): ${uri}`;
  }

  return null;
}

function mapClient(row: OAuthClientRow): OAuthClient {
  return {
    id: row.id,
    clientId: row.client_id,
    ownerUserId: row.owner_user_id,
    name: row.name,
    description: row.description,
    clientType: row.client_type,
    isPublic: isPublicClientType(row.client_type),
    logoUrl: row.logo_url,
    homepageUrl: row.homepage_url,
    privacyUrl: row.privacy_url,
    tosUrl: row.tos_url,
    redirectUris: JSON.parse(row.redirect_uris_json) as string[],
    postLogoutRedirectUris: JSON.parse(row.post_logout_redirect_uris_json) as string[],
    grantTypes: JSON.parse(row.grant_types_json) as string[],
    allowedScopes: JSON.parse(row.allowed_scopes_json) as string[],
    subjectType: row.subject_type,
    requirePkce: Number(row.require_pkce) === 1 || isPublicClientType(row.client_type),
    isTrustedFirstParty: Number(row.is_trusted_first_party) === 1,
    isVerified: Number(row.is_verified) === 1,
    status: row.status,
    accessTokenTtl: Number(row.access_token_ttl),
    idTokenTtl: Number(row.id_token_ttl),
    refreshTokenTtl: Number(row.refresh_token_ttl),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

export class ClientService {
  constructor(
    private readonly db: DbAdapter,
    private readonly config: AppConfig
  ) {}

  async findByClientId(clientId: string): Promise<OAuthClient | null> {
    const row = await this.db.queryOne<OAuthClientRow>(
      `SELECT * FROM oauth_clients WHERE client_id = $1`,
      [clientId]
    );
    return row ? mapClient(row) : null;
  }

  async listByOwner(ownerUserId: string): Promise<OAuthClient[]> {
    const rows = await this.db.query<OAuthClientRow>(
      `SELECT * FROM oauth_clients WHERE owner_user_id = $1 ORDER BY created_at DESC`,
      [ownerUserId]
    );
    return rows.map(mapClient);
  }

  async listAll(): Promise<OAuthClient[]> {
    const rows = await this.db.query<OAuthClientRow>(
      `SELECT * FROM oauth_clients ORDER BY created_at DESC`
    );
    return rows.map(mapClient);
  }

  async createClient(input: {
    ownerUserId: string;
    name: string;
    description?: string;
    clientType: ClientType;
    logoUrl?: string | null;
    homepageUrl?: string | null;
    privacyUrl?: string | null;
    tosUrl?: string | null;
    redirectUris: string[];
    postLogoutRedirectUris?: string[];
    grantTypes?: string[];
    allowedScopes?: string[];
    subjectType?: SubjectType;
    requirePkce?: boolean;
    isTrustedFirstParty?: boolean;
    isVerified?: boolean;
    accessTokenTtl?: number;
    idTokenTtl?: number;
    refreshTokenTtl?: number;
    fixedClientId?: string;
    fixedClientSecret?: string;
  }): Promise<{ client: OAuthClient; plainSecret: string | null }> {
    for (const uri of input.redirectUris) {
      const err = validateRedirectUri(uri, input.clientType, this.config.requireHttpsRedirectUris);
      if (err) throw new Error(err);
    }
    for (const uri of input.postLogoutRedirectUris ?? []) {
      const err = validateRedirectUri(uri, input.clientType, this.config.requireHttpsRedirectUris);
      if (err) throw new Error(`Post-logout URI invalid: ${err}`);
    }

    const isPublic = isPublicClientType(input.clientType);
    const defaultGrants =
      input.clientType === 'm2m'
        ? ['client_credentials']
        : input.clientType === 'device'
          ? ['urn:ietf:params:oauth:grant-type:device_code', 'refresh_token']
          : ['authorization_code', 'refresh_token'];

    const grantTypes = input.grantTypes && input.grantTypes.length > 0 ? input.grantTypes : defaultGrants;
    if (isPublic && grantTypes.includes('client_credentials')) {
      throw new Error('Public clients cannot use client_credentials grant type.');
    }

    const allowedScopes =
      input.allowedScopes && input.allowedScopes.length > 0
        ? Array.from(new Set(input.allowedScopes))
        : input.clientType === 'm2m'
          ? ['api:read']
          : ['openid', 'profile', 'email', 'offline_access'];

    const id = generateUuid();
    const clientId = input.fixedClientId ?? generatePrefixedId('nsid_cli', 14);
    const now = Date.now();

    const accessTtl = Math.min(Math.max(input.accessTokenTtl ?? 3600, 60), 86400);
    const idTtl = Math.min(Math.max(input.idTokenTtl ?? 3600, 60), 86400);
    const refreshTtl = Math.min(Math.max(input.refreshTokenTtl ?? 2592000, 300), 31536000);

    await this.db.execute(
      `INSERT INTO oauth_clients (
        id, client_id, owner_user_id, name, description, client_type,
        logo_url, homepage_url, privacy_url, tos_url,
        redirect_uris_json, post_logout_redirect_uris_json, grant_types_json, allowed_scopes_json,
        subject_type, require_pkce, is_trusted_first_party, is_verified, status,
        access_token_ttl, id_token_ttl, refresh_token_ttl, created_at, updated_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9, $10,
        $11, $12, $13, $14,
        $15, $16, $17, $18, 'active',
        $19, $20, $21, $22, $23
      )`,
      [
        id,
        clientId,
        input.ownerUserId,
        input.name.trim(),
        (input.description ?? '').trim(),
        input.clientType,
        input.logoUrl || null,
        input.homepageUrl || null,
        input.privacyUrl || null,
        input.tosUrl || null,
        JSON.stringify(Array.from(new Set(input.redirectUris))),
        JSON.stringify(Array.from(new Set(input.postLogoutRedirectUris ?? []))),
        JSON.stringify(Array.from(new Set(grantTypes))),
        JSON.stringify(allowedScopes),
        input.subjectType ?? 'public',
        isPublic || input.requirePkce !== false ? 1 : 0,
        input.isTrustedFirstParty ? 1 : 0,
        input.isVerified ? 1 : 0,
        accessTtl,
        idTtl,
        refreshTtl,
        now,
        now,
      ]
    );

    let plainSecret: string | null = null;
    if (!isPublic) {
      const created = await this.createClientSecret(
        clientId,
        'Primary Secret',
        input.fixedClientSecret
      );
      plainSecret = created.plainSecret;
    }

    const client = await this.findByClientId(clientId);
    if (!client) throw new Error('Failed to load newly created client');
    return { client, plainSecret };
  }

  async updateClient(
    clientId: string,
    updates: {
      name?: string;
      description?: string;
      logoUrl?: string | null;
      homepageUrl?: string | null;
      privacyUrl?: string | null;
      tosUrl?: string | null;
      redirectUris?: string[];
      postLogoutRedirectUris?: string[];
      grantTypes?: string[];
      allowedScopes?: string[];
      subjectType?: SubjectType;
      requirePkce?: boolean;
      accessTokenTtl?: number;
      idTokenTtl?: number;
      refreshTokenTtl?: number;
    }
  ): Promise<OAuthClient | null> {
    const existing = await this.findByClientId(clientId);
    if (!existing) return null;

    if (updates.redirectUris) {
      for (const uri of updates.redirectUris) {
        const err = validateRedirectUri(
          uri,
          existing.clientType,
          this.config.requireHttpsRedirectUris
        );
        if (err) throw new Error(err);
      }
    }
    if (updates.postLogoutRedirectUris) {
      for (const uri of updates.postLogoutRedirectUris) {
        const err = validateRedirectUri(
          uri,
          existing.clientType,
          this.config.requireHttpsRedirectUris
        );
        if (err) throw new Error(`Post-logout URI invalid: ${err}`);
      }
    }

    const nextRedirectUris = updates.redirectUris
      ? Array.from(new Set(updates.redirectUris))
      : existing.redirectUris;
    const nextPostLogout = updates.postLogoutRedirectUris
      ? Array.from(new Set(updates.postLogoutRedirectUris))
      : existing.postLogoutRedirectUris;
    const nextGrants = updates.grantTypes
      ? Array.from(new Set(updates.grantTypes))
      : existing.grantTypes;
    const nextScopes = updates.allowedScopes
      ? Array.from(new Set(updates.allowedScopes))
      : existing.allowedScopes;
    const requirePkce = existing.isPublic
      ? 1
      : (updates.requirePkce ?? existing.requirePkce)
        ? 1
        : 0;

    await this.db.execute(
      `UPDATE oauth_clients SET
        name = $1,
        description = $2,
        logo_url = $3,
        homepage_url = $4,
        privacy_url = $5,
        tos_url = $6,
        redirect_uris_json = $7,
        post_logout_redirect_uris_json = $8,
        grant_types_json = $9,
        allowed_scopes_json = $10,
        subject_type = $11,
        require_pkce = $12,
        access_token_ttl = $13,
        id_token_ttl = $14,
        refresh_token_ttl = $15,
        updated_at = $16
       WHERE client_id = $17`,
      [
        updates.name?.trim() ?? existing.name,
        updates.description?.trim() ?? existing.description,
        updates.logoUrl !== undefined ? updates.logoUrl || null : existing.logoUrl,
        updates.homepageUrl !== undefined ? updates.homepageUrl || null : existing.homepageUrl,
        updates.privacyUrl !== undefined ? updates.privacyUrl || null : existing.privacyUrl,
        updates.tosUrl !== undefined ? updates.tosUrl || null : existing.tosUrl,
        JSON.stringify(nextRedirectUris),
        JSON.stringify(nextPostLogout),
        JSON.stringify(nextGrants),
        JSON.stringify(nextScopes),
        updates.subjectType ?? existing.subjectType,
        requirePkce,
        Math.min(Math.max(updates.accessTokenTtl ?? existing.accessTokenTtl, 60), 86400),
        Math.min(Math.max(updates.idTokenTtl ?? existing.idTokenTtl, 60), 86400),
        Math.min(Math.max(updates.refreshTokenTtl ?? existing.refreshTokenTtl, 300), 31536000),
        Date.now(),
        clientId,
      ]
    );

    return this.findByClientId(clientId);
  }

  async deleteClient(clientId: string): Promise<void> {
    await this.db.execute(`DELETE FROM oauth_clients WHERE client_id = $1`, [clientId]);
  }

  async createClientSecret(
    clientId: string,
    label = 'Rotated Secret',
    fixedSecret?: string
  ): Promise<{ metadata: ClientSecretMetadata; plainSecret: string }> {
    const activeSecrets = await this.db.query<{ id: string }>(
      `SELECT id FROM client_secrets WHERE client_id = $1 AND status = 'active'`,
      [clientId]
    );
    if (activeSecrets.length >= 3) {
      throw new Error('Maximum of 3 concurrent active secrets allowed per client. Revoke an old secret first.');
    }

    const plainSecret = fixedSecret ?? generatePrefixedId('nsid_sec', 28);
    const secretHash = await hashSecret(plainSecret);
    const secretPrefix = plainSecret.slice(0, 15);
    const id = generateUuid();
    const now = Date.now();

    await this.db.execute(
      `INSERT INTO client_secrets (id, client_id, label, secret_prefix, secret_hash, status, last_used_at, created_at, revoked_at)
       VALUES ($1, $2, $3, $4, $5, 'active', NULL, $6, NULL)`,
      [id, clientId, label, secretPrefix, secretHash, now]
    );

    return {
      plainSecret,
      metadata: {
        id,
        clientId,
        label,
        secretPrefix,
        status: 'active',
        lastUsedAt: null,
        createdAt: now,
        revokedAt: null,
      },
    };
  }

  async listClientSecrets(clientId: string): Promise<ClientSecretMetadata[]> {
    const rows = await this.db.query<{
      id: string;
      client_id: string;
      label: string;
      secret_prefix: string;
      status: 'active' | 'revoked';
      last_used_at: number | null;
      created_at: number;
      revoked_at: number | null;
    }>(
      `SELECT id, client_id, label, secret_prefix, status, last_used_at, created_at, revoked_at
       FROM client_secrets WHERE client_id = $1 ORDER BY created_at DESC`,
      [clientId]
    );
    return rows.map((r) => ({
      id: r.id,
      clientId: r.client_id,
      label: r.label,
      secretPrefix: r.secret_prefix,
      status: r.status,
      lastUsedAt: r.last_used_at ? Number(r.last_used_at) : null,
      createdAt: Number(r.created_at),
      revokedAt: r.revoked_at ? Number(r.revoked_at) : null,
    }));
  }

  async revokeClientSecret(clientId: string, secretId: string): Promise<void> {
    await this.db.execute(
      `UPDATE client_secrets SET status = 'revoked', revoked_at = $1 WHERE id = $2 AND client_id = $3 AND status = 'active'`,
      [Date.now(), secretId, clientId]
    );
  }

  async verifyClientSecret(clientId: string, plainSecret: string): Promise<boolean> {
    const rows = await this.db.query<{ id: string; secret_hash: string }>(
      `SELECT id, secret_hash FROM client_secrets WHERE client_id = $1 AND status = 'active'`,
      [clientId]
    );

    for (const row of rows) {
      if (await verifySecret(plainSecret, row.secret_hash)) {
        await this.db.execute(`UPDATE client_secrets SET last_used_at = $1 WHERE id = $2`, [
          Date.now(),
          row.id,
        ]);
        return true;
      }
    }
    return false;
  }

  /**
   * Extracts and authenticates OAuth 2.0 client credentials from HTTP Basic header or request body.
   */
  async authenticateClientRequest(
    req: FastifyRequest,
    body: Record<string, unknown>,
    options: { allowPublic?: boolean } = {}
  ): Promise<{ client: OAuthClient; authMethod: 'client_secret_basic' | 'client_secret_post' | 'none' } | null> {
    let clientId: string | undefined;
    let clientSecret: string | undefined;
    let authMethod: 'client_secret_basic' | 'client_secret_post' | 'none' = 'none';

    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.toLowerCase().startsWith('basic ')) {
      const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
      const sep = decoded.indexOf(':');
      if (sep !== -1) {
        clientId = decodeURIComponent(decoded.slice(0, sep));
        clientSecret = decodeURIComponent(decoded.slice(sep + 1));
        authMethod = 'client_secret_basic';
      }
    }

    if (!clientId && typeof body.client_id === 'string') {
      clientId = body.client_id;
      if (typeof body.client_secret === 'string' && body.client_secret.length > 0) {
        clientSecret = body.client_secret;
        authMethod = 'client_secret_post';
      }
    }

    if (!clientId) return null;

    const client = await this.findByClientId(clientId);
    if (!client || client.status !== 'active') return null;

    if (client.isPublic) {
      if (!options.allowPublic) return null;
      return { client, authMethod: 'none' };
    }

    if (!clientSecret) return null;
    const valid = await this.verifyClientSecret(client.clientId, clientSecret);
    if (!valid) return null;

    return { client, authMethod };
  }
}
