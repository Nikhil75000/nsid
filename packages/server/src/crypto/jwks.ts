import {
  SignJWT,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  type CryptoKey,
  type JWK,
  type JWTPayload,
} from 'jose';
import type { AppConfig } from '../config/env.js';
import type { DbAdapter } from '../db/types.js';
import { decryptAtRest, encryptAtRest, generatePrefixedId, sha256Hex } from './encryption.js';

export type SigningAlg = 'RS256' | 'ES256';

interface SigningKeyRow {
  kid: string;
  alg: SigningAlg;
  public_jwk_json: string;
  private_jwk_enc: string;
  status: 'active' | 'retiring' | 'revoked';
  created_at: number;
  retires_at: number | null;
  expires_at: number | null;
}

interface LoadedKey {
  kid: string;
  alg: SigningAlg;
  publicJwk: JWK;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  status: 'active' | 'retiring';
  createdAt: number;
  retiresAt: number | null;
  expiresAt: number | null;
}

export interface PublicKeySummary {
  kid: string;
  alg: SigningAlg;
  status: 'active' | 'retiring' | 'revoked';
  createdAt: number;
  retiresAt: number | null;
  expiresAt: number | null;
}

export class JwksManager {
  private keys = new Map<string, LoadedKey>();
  private activeKey: LoadedKey | null = null;
  private lastLoadedAt = 0;
  private jwksEtag = '';
  private readonly cacheTtlMs = 30_000;

  constructor(
    private readonly db: DbAdapter,
    private readonly config: AppConfig
  ) {}

  async init(): Promise<void> {
    await this.reloadFromDb();
    if (!this.activeKey) {
      await this.generateAndActivateKey(this.config.defaultSigningAlg);
    }
  }

  private async ensureFresh(force = false): Promise<void> {
    if (force || !this.activeKey || Date.now() - this.lastLoadedAt > this.cacheTtlMs) {
      await this.reloadFromDb();
      if (!this.activeKey) {
        await this.generateAndActivateKey(this.config.defaultSigningAlg);
      }
    }
  }

  async reloadFromDb(): Promise<void> {
    const now = Date.now();
    // Clean up expired retiring keys
    await this.db.execute(
      `UPDATE signing_keys SET status = 'revoked' WHERE status = 'retiring' AND expires_at IS NOT NULL AND expires_at <= $1`,
      [now]
    );

    const rows = await this.db.query<SigningKeyRow>(
      `SELECT * FROM signing_keys WHERE status IN ('active', 'retiring') ORDER BY created_at DESC`
    );

    const nextMap = new Map<string, LoadedKey>();
    let nextActive: LoadedKey | null = null;

    for (const row of rows) {
      const publicJwk = JSON.parse(row.public_jwk_json) as JWK;
      const privateJwkStr = decryptAtRest(
        row.private_jwk_enc,
        this.config.masterEncryptionKey,
        'signing-key'
      );
      const privateJwk = JSON.parse(privateJwkStr) as JWK;

      const privateKey = (await importJWK(privateJwk, row.alg)) as CryptoKey;
      const publicKey = (await importJWK(publicJwk, row.alg)) as CryptoKey;

      const loaded: LoadedKey = {
        kid: row.kid,
        alg: row.alg,
        publicJwk,
        privateKey,
        publicKey,
        status: row.status === 'active' ? 'active' : 'retiring',
        createdAt: Number(row.created_at),
        retiresAt: row.retires_at ? Number(row.retires_at) : null,
        expiresAt: row.expires_at ? Number(row.expires_at) : null,
      };
      nextMap.set(row.kid, loaded);
      if (loaded.status === 'active' && !nextActive) {
        nextActive = loaded;
      }
    }

    this.keys = nextMap;
    this.activeKey = nextActive;
    this.lastLoadedAt = Date.now();
    this.jwksEtag = `"${sha256Hex(JSON.stringify(Array.from(nextMap.keys()).sort())).slice(0, 16)}"`;
  }

  async generateAndActivateKey(alg: SigningAlg = this.config.defaultSigningAlg): Promise<PublicKeySummary> {
    const { publicKey, privateKey } = await generateKeyPair(alg, {
      extractable: true,
      ...(alg === 'RS256' ? { modulusLength: 2048 } : {}),
    });

    const kid = generatePrefixedId('nsid_key', 10);
    const rawPub = await exportJWK(publicKey);
    const rawPriv = await exportJWK(privateKey);

    const publicJwk: JWK = {
      ...rawPub,
      kid,
      use: 'sig',
      alg,
    };
    const privateJwk: JWK = {
      ...rawPriv,
      kid,
      use: 'sig',
      alg,
    };

    const now = Date.now();
    const graceExpiresAt = now + this.config.keyRotationGraceSeconds * 1000;
    const encryptedPrivate = encryptAtRest(
      JSON.stringify(privateJwk),
      this.config.masterEncryptionKey,
      'signing-key'
    );

    await this.db.transaction(async (tx) => {
      // Transition any previously active key to retiring for zero-downtime verification
      await tx.execute(
        `UPDATE signing_keys SET status = 'retiring', retires_at = $1, expires_at = $2 WHERE status = 'active'`,
        [now, graceExpiresAt]
      );
      await tx.execute(
        `INSERT INTO signing_keys (kid, alg, public_jwk_json, private_jwk_enc, status, created_at, retires_at, expires_at)
         VALUES ($1, $2, $3, $4, 'active', $5, NULL, NULL)`,
        [kid, alg, JSON.stringify(publicJwk), encryptedPrivate, now]
      );
    });

    await this.reloadFromDb();
    return {
      kid,
      alg,
      status: 'active',
      createdAt: now,
      retiresAt: null,
      expiresAt: null,
    };
  }

  async getPublicJwks(): Promise<{ jwks: { keys: JWK[] }; etag: string }> {
    await this.ensureFresh();
    const keys = Array.from(this.keys.values()).map((k) => k.publicJwk);
    return { jwks: { keys }, etag: this.jwksEtag };
  }

  async listKeys(): Promise<PublicKeySummary[]> {
    const rows = await this.db.query<SigningKeyRow>(
      `SELECT kid, alg, status, created_at, retires_at, expires_at FROM signing_keys ORDER BY created_at DESC LIMIT 20`
    );
    return rows.map((r) => ({
      kid: r.kid,
      alg: r.alg,
      status: r.status,
      createdAt: Number(r.created_at),
      retiresAt: r.retires_at ? Number(r.retires_at) : null,
      expiresAt: r.expires_at ? Number(r.expires_at) : null,
    }));
  }

  async signJwt(
    payload: JWTPayload,
    options: {
      expiresInSeconds: number;
      typ?: string;
      audience?: string | string[];
      subject?: string;
      jti?: string;
    }
  ): Promise<string> {
    await this.ensureFresh();
    if (!this.activeKey) {
      throw new Error('No active signing key available');
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const signer = new SignJWT(payload)
      .setProtectedHeader({
        alg: this.activeKey.alg,
        kid: this.activeKey.kid,
        typ: options.typ ?? 'JWT',
      })
      .setIssuer(this.config.issuerUrl)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + options.expiresInSeconds);

    if (options.audience) signer.setAudience(options.audience);
    if (options.subject) signer.setSubject(options.subject);
    if (options.jti) signer.setJti(options.jti);

    return signer.sign(this.activeKey.privateKey);
  }

  async verifyJwt<T extends JWTPayload = JWTPayload>(
    token: string,
    options: { audience?: string | string[]; ignoreExpiration?: boolean } = {}
  ): Promise<{ payload: T; kid: string; alg: SigningAlg }> {
    const header = decodeProtectedHeader(token);
    if (!header.kid || (header.alg !== 'RS256' && header.alg !== 'ES256')) {
      throw new Error('Unsupported JWT algorithm or missing kid');
    }

    await this.ensureFresh();
    let key = this.keys.get(header.kid);
    if (!key) {
      // Multi-node cluster catch-up: another replica may have just rotated keys
      await this.ensureFresh(true);
      key = this.keys.get(header.kid);
    }
    if (!key || key.alg !== header.alg) {
      throw new Error('Unknown or mismatched signing key');
    }

    const { payload } = await jwtVerify(token, key.publicKey, {
      issuer: this.config.issuerUrl,
      algorithms: [key.alg],
      clockTolerance: this.config.clockSkewSeconds,
      audience: options.audience,
      ...(options.ignoreExpiration ? { currentDate: new Date(0) } : {}),
    });

    return { payload: payload as T, kid: key.kid, alg: key.alg };
  }

  hasActiveKey(): boolean {
    return this.activeKey !== null;
  }
}
