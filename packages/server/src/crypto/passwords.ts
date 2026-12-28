import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 64;

// Pre-generated dummy hash for constant-time rejection when a user does not exist
const DUMMY_SALT = Buffer.from('0123456789abcdef0123456789abcdef', 'hex');

/**
 * Hashes a password or client secret using memory-hard scrypt.
 * Format: $scrypt$N$r$p$<salt_b64url>$<derived_b64url>
 */
export async function hashSecret(plain: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  const derived = (await scryptAsync(plain, salt, KEY_LEN)) as Buffer;
  return `$scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

export async function verifySecret(plain: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  // ['', 'scrypt', N, r, p, salt, hash]
  if (parts.length !== 7 || parts[1] !== 'scrypt') {
    return false;
  }
  const salt = Buffer.from(parts[5], 'base64url');
  const expected = Buffer.from(parts[6], 'base64url');
  const derived = (await scryptAsync(plain, salt, expected.length)) as Buffer;
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

/**
 * Executes an equivalent scrypt derivation to prevent timing-based account enumeration.
 */
export async function dummyVerifySecret(plain: string): Promise<void> {
  await scryptAsync(plain || 'dummy-password', DUMMY_SALT, KEY_LEN);
}

export function validatePasswordStrength(password: string): string | null {
  if (password.length < 10) {
    return 'Password must be at least 10 characters long.';
  }
  if (password.length > 128) {
    return 'Password must be at most 128 characters long.';
  }
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  const classes = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
  if (classes < 3) {
    return 'Password must include at least 3 of: lowercase, uppercase, numbers, and symbols.';
  }
  return null;
}
