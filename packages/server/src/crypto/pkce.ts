import { sha256Base64Url, timingSafeEqualStr } from './encryption.js';

const PKCE_VERIFIER_REGEX = /^[A-Za-z0-9\-._~]{43,128}$/;

export function isValidCodeVerifier(verifier: string): boolean {
  return PKCE_VERIFIER_REGEX.test(verifier);
}

/**
 * Verifies RFC 7636 PKCE code_verifier against stored code_challenge.
 * Only S256 is accepted to prevent PKCE downgrade attacks.
 */
export function verifyPkce(
  codeVerifier: string | undefined,
  codeChallenge: string,
  method: string | null | undefined
): boolean {
  if (!codeVerifier || !isValidCodeVerifier(codeVerifier)) {
    return false;
  }
  if (method !== 'S256') {
    return false;
  }
  const computed = sha256Base64Url(codeVerifier);
  return timingSafeEqualStr(computed, codeChallenge);
}
