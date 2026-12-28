import crypto from 'node:crypto';

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function generateUuid(): string {
  return crypto.randomUUID();
}

export function generatePrefixedId(prefix: string, bytes = 18): string {
  return `${prefix}_${crypto.randomBytes(bytes).toString('base64url')}`;
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function sha256Base64Url(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('base64url');
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Perform a dummy equal-length comparison to keep timing uniform
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Derives a purpose-specific 32-byte key from MASTER_ENCRYPTION_KEY via HKDF-SHA256.
 */
export function deriveSubkey(masterKey: Buffer, info: string): Buffer {
  return Buffer.from(crypto.hkdfSync('sha256', masterKey, Buffer.alloc(0), info, 32));
}

/**
 * Encrypts sensitive strings (private JWKs, TOTP secrets) at rest using AES-256-GCM.
 * Format: v1:<iv_b64url>:<tag_b64url>:<ciphertext_b64url>
 */
export function encryptAtRest(plaintext: string, masterKey: Buffer, context = 'default'): string {
  const key = deriveSubkey(masterKey, `nsid:enc:v1:${context}`);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
}

export function decryptAtRest(ciphertext: string, masterKey: Buffer, context = 'default'): string {
  const parts = ciphertext.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted payload format');
  }
  const key = deriveSubkey(masterKey, `nsid:enc:v1:${context}`);
  const iv = Buffer.from(parts[1], 'base64url');
  const tag = Buffer.from(parts[2], 'base64url');
  const data = Buffer.from(parts[3], 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(context, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

/**
 * Computes a deterministic, non-correlatable pairwise subject identifier (OIDC Core §8.1).
 */
export function computePairwiseSub(
  userId: string,
  sectorIdentifier: string,
  masterKey: Buffer
): string {
  const key = deriveSubkey(masterKey, 'nsid:pairwise-sub:v1');
  return crypto
    .createHmac('sha256', key)
    .update(`${sectorIdentifier}|${userId}`)
    .digest('base64url');
}

/**
 * Computes at_hash (OIDC Core §3.1.3.6) for RS256 / ES256: left-most 128 bits of SHA-256.
 */
export function computeAtHash(accessToken: string): string {
  const hash = crypto.createHash('sha256').update(accessToken, 'ascii').digest();
  return hash.subarray(0, 16).toString('base64url');
}
