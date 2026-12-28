import crypto from 'node:crypto';
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp, type BuiltServer } from '../src/app.js';
import { loadConfig } from '../src/config/env.js';
import { computeAtHash } from '../src/crypto/encryption.js';
import { generateTotpToken } from '../src/crypto/totp.js';

function createPkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

class CookieJar {
  private map = new Map<string, string>();

  absorb(setCookieHeader: string | string[] | undefined) {
    if (!setCookieHeader) return;
    const list = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
    for (const raw of list) {
      const [pair] = raw.split(';');
      const eq = pair.indexOf('=');
      if (eq === -1) continue;
      const name = pair.slice(0, eq).trim();
      const val = pair.slice(eq + 1).trim();
      if (val === '' || raw.toLowerCase().includes('max-age=0')) {
        this.map.delete(name);
      } else {
        this.map.set(name, val);
      }
    }
  }

  header(): string {
    return Array.from(this.map.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  get(name: string): string | undefined {
    return this.map.get(name);
  }
}

describe('NSID OIDC 1.0 & OAuth 2.1 Provider — Full Compliance & Security Suite', () => {
  let built: BuiltServer;
  const ISSUER = 'http://localhost:4000';
  const DEMO_CLIENT_ID = 'nsid_cli_demo_app';
  const DEMO_CLIENT_SECRET = 'nsid_sec_demo_local_secret_2026';
  const DEMO_REDIRECT = 'http://localhost:4100/callback';
  const BASIC_DEMO = `Basic ${Buffer.from(`${DEMO_CLIENT_ID}:${DEMO_CLIENT_SECRET}`).toString('base64')}`;

  beforeAll(async () => {
    const config = loadConfig({
      NODE_ENV: 'test',
      PROVIDER_NAME: 'NSID',
      ISSUER_URL: ISSUER,
      DB_DRIVER: 'sqlite',
      SQLITE_PATH: ':memory:',
      CACHE_DRIVER: 'memory',
      RATE_LIMIT_GLOBAL_MAX: '500',
      RATE_LIMIT_LOGIN_MAX: '30',
      RATE_LIMIT_TOKEN_MAX: '100',
      BOOTSTRAP_ADMIN_EMAIL: 'admin@nsid.local',
      BOOTSTRAP_ADMIN_PASSWORD: 'Admin@NSID2026!',
      BOOTSTRAP_DEMO_CLIENT: 'true',
      DEMO_CLIENT_ORIGIN: 'http://localhost:4100',
    });
    built = await buildApp(config);
  });

  afterAll(async () => {
    await built.closeAll();
  });

  async function loginAs(email: string, password: string) {
    const jar = new CookieJar();
    const cfgRes = await built.app.inject({ method: 'GET', url: '/api/public/config' });
    jar.absorb(cfgRes.headers['set-cookie']);
    const csrf = cfgRes.json().csrfToken as string;

    const loginRes = await built.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: { identifier: email, password },
    });
    jar.absorb(loginRes.headers['set-cookie']);
    return { jar, csrf, loginRes };
  }

  it('1. serves spec-compliant Discovery, Public-Only JWKS with ETag, Health & Metrics', async () => {
    const disc = await built.app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    expect(disc.statusCode).toBe(200);
    const body = disc.json();
    expect(body.issuer).toBe(ISSUER);
    expect(body.authorization_endpoint).toBe(`${ISSUER}/oauth2/authorize`);
    expect(body.token_endpoint).toBe(`${ISSUER}/oauth2/token`);
    expect(body.jwks_uri).toBe(`${ISSUER}/oauth2/jwks.json`);
    expect(body.pushed_authorization_request_endpoint).toBe(`${ISSUER}/oauth2/par`);
    expect(body.code_challenge_methods_supported).toEqual(['S256']);

    const jwksRes = await built.app.inject({ method: 'GET', url: '/oauth2/jwks.json' });
    expect(jwksRes.statusCode).toBe(200);
    const jwks = jwksRes.json() as JSONWebKeySet;
    expect(jwks.keys.length).toBeGreaterThanOrEqual(1);
    for (const k of jwks.keys) {
      // Private key material must NEVER be exposed
      expect(k.d).toBeUndefined();
      expect(k.p).toBeUndefined();
      expect(k.q).toBeUndefined();
    }
    const etag = jwksRes.headers.etag as string;
    const jwks304 = await built.app.inject({
      method: 'GET',
      url: '/oauth2/jwks.json',
      headers: { 'if-none-match': etag },
    });
    expect(jwks304.statusCode).toBe(304);

    const ready = await built.app.inject({ method: 'GET', url: '/readyz' });
    expect(ready.statusCode).toBe(200);
    expect(ready.json().status).toBe('ready');

    const metrics = await built.app.inject({ method: 'GET', url: '/metrics' });
    expect(metrics.statusCode).toBe(200);
    expect(metrics.body).toContain('nsid_process_uptime_seconds');
  });

  it('2. blocks open redirect & PKCE downgrade attacks', async () => {
    const badRedirect = await built.app.inject({
      method: 'GET',
      url: `/oauth2/authorize?client_id=${DEMO_CLIENT_ID}&redirect_uri=https://evil.example.com/steal&response_type=code&scope=openid`,
    });
    expect(badRedirect.statusCode).toBe(302);
    expect(badRedirect.headers.location).toMatch(/^\/oauth-error\?error=invalid_redirect_uri/);

    const plainPkce = await built.app.inject({
      method: 'GET',
      url: `/oauth2/authorize?client_id=${DEMO_CLIENT_ID}&redirect_uri=${encodeURIComponent(DEMO_REDIRECT)}&response_type=code&scope=openid&code_challenge=abc&code_challenge_method=plain&state=s1`,
    });
    expect(plainPkce.statusCode).toBe(302);
    expect(plainPkce.headers.location).toContain('error=invalid_request');
    expect(plainPkce.headers.location).toContain('state=s1');
  });

  it('3. completes full Auth Code + PKCE + Consent + JWKS ID Token verify + UserInfo + Silent Auth', async () => {
    const { jar, csrf, loginRes } = await loginAs('admin@nsid.local', 'Admin@NSID2026!');
    expect(loginRes.statusCode).toBe(200);

    const pkce = createPkce();
    const state = 'state_xyz_123';
    const nonce = 'nonce_abc_789';

    // Step A: Authorize redirects to consent screen (not first-party trusted yet)
    const authRes = await built.app.inject({
      method: 'GET',
      url: `/oauth2/authorize?client_id=${DEMO_CLIENT_ID}&redirect_uri=${encodeURIComponent(DEMO_REDIRECT)}&response_type=code&scope=${encodeURIComponent('openid profile email offline_access')}&state=${state}&nonce=${nonce}&code_challenge=${pkce.challenge}&code_challenge_method=S256`,
      headers: { cookie: jar.header() },
    });
    expect(authRes.statusCode).toBe(302);
    const consentLoc = authRes.headers.location as string;
    expect(consentLoc).toMatch(/^\/consent\?tx=/);
    const txId = new URL(`http://local${consentLoc}`).searchParams.get('tx')!;

    // Step B: Approve consent
    const consentRes = await built.app.inject({
      method: 'POST',
      url: '/api/oauth/consent',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: { txId, decision: 'approve', remember: true },
    });
    expect(consentRes.statusCode).toBe(200);
    const cbUrl = new URL(consentRes.json().redirectUrl as string);
    expect(cbUrl.origin + cbUrl.pathname).toBe(DEMO_REDIRECT);
    expect(cbUrl.searchParams.get('state')).toBe(state);
    const code = cbUrl.searchParams.get('code')!;
    expect(code.length).toBeGreaterThan(20);

    // Step C: Wrong PKCE verifier fails? Wait — note that failed code exchange consumes code,
    // so test valid exchange first, then test replay attack on the SAME code!
    const tokenRes = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: {
        authorization: BASIC_DEMO,
        'content-type': 'application/x-www-form-urlencoded',
      },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: DEMO_REDIRECT,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(tokenRes.statusCode).toBe(200);
    const tokens = tokenRes.json();
    expect(tokens.token_type).toBe('Bearer');
    expect(tokens.access_token).toBeTruthy();
    expect(tokens.id_token).toBeTruthy();
    expect(tokens.refresh_token).toBeTruthy();

    // Verify ID Token cryptographically against published JWKS
    const jwksRes = await built.app.inject({ method: 'GET', url: '/oauth2/jwks.json' });
    const localJwks = createLocalJWKSet(jwksRes.json() as JSONWebKeySet);
    const { payload } = await jwtVerify(tokens.id_token, localJwks, {
      issuer: ISSUER,
      audience: DEMO_CLIENT_ID,
    });
    expect(payload.nonce).toBe(nonce);
    expect(payload.azp).toBe(DEMO_CLIENT_ID);
    expect(payload.email).toBe('admin@nsid.local');
    expect(payload.at_hash).toBe(computeAtHash(tokens.access_token));
    expect(typeof payload.auth_time).toBe('number');

    // Verify UserInfo endpoint returns scope-filtered claims
    const uiRes = await built.app.inject({
      method: 'GET',
      url: '/oauth2/userinfo',
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(uiRes.statusCode).toBe(200);
    expect(uiRes.json().email).toBe('admin@nsid.local');
    expect(uiRes.json().sub).toBe(payload.sub);

    // Step D: Authorization Code Replay Attack MUST revoke issued access & refresh tokens!
    const replayRes = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: {
        authorization: BASIC_DEMO,
        'content-type': 'application/x-www-form-urlencoded',
      },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: DEMO_REDIRECT,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(replayRes.statusCode).toBe(400);
    expect(replayRes.json().error).toBe('invalid_grant');

    // Previously valid access token is NOW IMMEDIATELY REVOKED!
    const uiAfterReplay = await built.app.inject({
      method: 'GET',
      url: '/oauth2/userinfo',
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(uiAfterReplay.statusCode).toBe(401);

    // Step E: Silent auth (prompt=none) works immediately because consent was remembered!
    const pkce2 = createPkce();
    const silentRes = await built.app.inject({
      method: 'GET',
      url: `/oauth2/authorize?client_id=${DEMO_CLIENT_ID}&redirect_uri=${encodeURIComponent(DEMO_REDIRECT)}&response_type=code&scope=${encodeURIComponent('openid profile email offline_access')}&prompt=none&state=silent1&code_challenge=${pkce2.challenge}&code_challenge_method=S256`,
      headers: { cookie: jar.header() },
    });
    expect(silentRes.statusCode).toBe(302);
    const silentCb = new URL(silentRes.headers.location as string);
    expect(silentCb.searchParams.get('code')).toBeTruthy();
    expect(silentCb.searchParams.get('state')).toBe('silent1');

    // Step F: Refresh Token Rotation + Reuse Detection Family Revocation!
    const tok2Res = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { authorization: BASIC_DEMO, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code: silentCb.searchParams.get('code')!,
        redirect_uri: DEMO_REDIRECT,
        code_verifier: pkce2.verifier,
      }).toString(),
    });
    const rt1 = tok2Res.json().refresh_token as string;

    // Rotate RT1 -> RT2
    const rotRes = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { authorization: BASIC_DEMO, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt1 }).toString(),
    });
    expect(rotRes.statusCode).toBe(200);
    const rt2 = rotRes.json().refresh_token as string;
    const at2 = rotRes.json().access_token as string;
    expect(rt2).not.toBe(rt1);

    // Attacker replays rotated RT1 -> MUST fail AND revoke RT2 & AT2!
    const reuseRes = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { authorization: BASIC_DEMO, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt1 }).toString(),
    });
    expect(reuseRes.statusCode).toBe(400);
    expect(reuseRes.json().error).toBe('invalid_grant');

    // Legitimate RT2 is now revoked too (entire family revoked)
    const rt2Attempt = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { authorization: BASIC_DEMO, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt2 }).toString(),
    });
    expect(rt2Attempt.statusCode).toBe(400);

    // AT2 is immediately invalidated too
    const at2Check = await built.app.inject({
      method: 'GET',
      url: '/oauth2/userinfo',
      headers: { authorization: `Bearer ${at2}` },
    });
    expect(at2Check.statusCode).toBe(401);
  });

  it('4. supports PAR (RFC 9126), M2M client_credentials, Introspection isolation & Revocation', async () => {
    const { jar, csrf } = await loginAs('admin@nsid.local', 'Admin@NSID2026!');

    // PAR request
    const pkce = createPkce();
    const parRes = await built.app.inject({
      method: 'POST',
      url: '/oauth2/par',
      headers: { authorization: BASIC_DEMO, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        response_type: 'code',
        redirect_uri: DEMO_REDIRECT,
        scope: 'openid profile',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'par_state',
      }).toString(),
    });
    expect(parRes.statusCode).toBe(201);
    const requestUri = parRes.json().request_uri as string;
    expect(requestUri).toMatch(/^urn:ietf:params:oauth:request_uri:/);

    // Consume PAR request_uri once
    const parAuth = await built.app.inject({
      method: 'GET',
      url: `/oauth2/authorize?client_id=${DEMO_CLIENT_ID}&request_uri=${encodeURIComponent(requestUri)}`,
      headers: { cookie: jar.header() },
    });
    expect(parAuth.statusCode).toBe(302);
    expect(parAuth.headers.location).toContain('code=');

    // Reusing PAR request_uri fails
    const parReplay = await built.app.inject({
      method: 'GET',
      url: `/oauth2/authorize?client_id=${DEMO_CLIENT_ID}&request_uri=${encodeURIComponent(requestUri)}`,
      headers: { cookie: jar.header() },
    });
    expect(parReplay.headers.location).toContain('invalid_request_uri');

    // Create M2M client via Developer API
    const m2mCreate = await built.app.inject({
      method: 'POST',
      url: '/api/developer/clients',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: {
        name: 'Billing Worker M2M',
        clientType: 'm2m',
        allowedScopes: ['billing:read', 'billing:write'],
      },
    });
    expect(m2mCreate.statusCode).toBe(201);
    const m2mId = m2mCreate.json().client.clientId as string;
    const m2mSecret = m2mCreate.json().clientSecret as string;
    const basicM2m = `Basic ${Buffer.from(`${m2mId}:${m2mSecret}`).toString('base64')}`;

    // Obtain M2M access token
    const m2mTok = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { authorization: basicM2m, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        scope: 'billing:read',
      }).toString(),
    });
    expect(m2mTok.statusCode).toBe(200);
    const m2mAccessToken = m2mTok.json().access_token as string;

    // Introspect by owning client -> active: true
    const introOwn = await built.app.inject({
      method: 'POST',
      url: '/oauth2/introspect',
      headers: { authorization: basicM2m, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ token: m2mAccessToken }).toString(),
    });
    expect(introOwn.statusCode).toBe(200);
    expect(introOwn.json().active).toBe(true);
    expect(introOwn.json().scope).toBe('billing:read');

    // Introspect by DIFFERENT client -> active: false (cross-client isolation!)
    const introOther = await built.app.inject({
      method: 'POST',
      url: '/oauth2/introspect',
      headers: { authorization: BASIC_DEMO, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ token: m2mAccessToken }).toString(),
    });
    expect(introOther.statusCode).toBe(200);
    expect(introOther.json().active).toBe(false);

    // Revoke token -> owning client introspects active: false
    const rev = await built.app.inject({
      method: 'POST',
      url: '/oauth2/revoke',
      headers: { authorization: basicM2m, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ token: m2mAccessToken }).toString(),
    });
    expect(rev.statusCode).toBe(200);
    const introAfterRev = await built.app.inject({
      method: 'POST',
      url: '/oauth2/introspect',
      headers: { authorization: basicM2m, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ token: m2mAccessToken }).toString(),
    });
    expect(introAfterRev.json().active).toBe(false);

    // Dual-secret zero-downtime rotation on M2M client
    const sec2Res = await built.app.inject({
      method: 'POST',
      url: `/api/developer/clients/${m2mId}/secrets`,
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: { label: 'Secondary Secret' },
    });
    expect(sec2Res.statusCode).toBe(201);
    const m2mSecret2 = sec2Res.json().clientSecret as string;
    const basicM2m2 = `Basic ${Buffer.from(`${m2mId}:${m2mSecret2}`).toString('base64')}`;

    const tokWithSec2 = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { authorization: basicM2m2, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ grant_type: 'client_credentials' }).toString(),
    });
    expect(tokWithSec2.statusCode).toBe(200);
  });

  it('5. supports Device Authorization Flow (RFC 8628) & Zero-Downtime JWKS Key Rotation (RS256 -> ES256)', async () => {
    const { jar, csrf } = await loginAs('admin@nsid.local', 'Admin@NSID2026!');

    // Create Device Client
    const devCreate = await built.app.inject({
      method: 'POST',
      url: '/api/developer/clients',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: { name: 'NSID CLI Tool', clientType: 'device' },
    });
    expect(devCreate.statusCode).toBe(201);
    const devClientId = devCreate.json().client.clientId as string;

    // Request device code
    const dcRes = await built.app.inject({
      method: 'POST',
      url: '/oauth2/device_authorization',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ client_id: devClientId, scope: 'openid profile email' }).toString(),
    });
    expect(dcRes.statusCode).toBe(200);
    const { device_code, user_code } = dcRes.json() as { device_code: string; user_code: string };
    expect(user_code).toMatch(/^[A-Z]{4}-[A-Z]{4}$/);

    // Polling before approval -> authorization_pending
    const poll1 = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        client_id: devClientId,
        device_code,
      }).toString(),
    });
    expect(poll1.statusCode).toBe(400);
    expect(poll1.json().error).toBe('authorization_pending');

    // User approves device code
    const approve = await built.app.inject({
      method: 'POST',
      url: '/api/oauth/device/decision',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: { userCode: user_code, decision: 'approve' },
    });
    expect(approve.statusCode).toBe(200);

    // Polling after approval -> token issued (signed with RS256)
    const poll2 = await built.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        client_id: devClientId,
        device_code,
      }).toString(),
    });
    expect(poll2.statusCode).toBe(200);
    const oldAccessToken = poll2.json().access_token as string;

    // Admin rotates JWKS to ES256 (zero-downtime!)
    const rot = await built.app.inject({
      method: 'POST',
      url: '/api/admin/jwks/rotate',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: { alg: 'ES256' },
    });
    expect(rot.statusCode).toBe(201);
    expect(rot.json().key.alg).toBe('ES256');

    // JWKS now advertises both active ES256 and retiring RS256
    const jwksAfter = (await built.app.inject({ method: 'GET', url: '/oauth2/jwks.json' })).json() as JSONWebKeySet;
    expect(jwksAfter.keys.length).toBeGreaterThanOrEqual(2);

    // Token issued BEFORE rotation STILL works at /oauth2/userinfo!
    const uiOldToken = await built.app.inject({
      method: 'GET',
      url: '/oauth2/userinfo',
      headers: { authorization: `Bearer ${oldAccessToken}` },
    });
    expect(uiOldToken.statusCode).toBe(200);
    expect(uiOldToken.json().email).toBe('admin@nsid.local');
  });

  it('6. enforces TOTP 2FA (offline SVG QR + Recovery Codes) and brute-force account lockout', async () => {
    // Register a fresh test user
    const jar = new CookieJar();
    const cfgRes = await built.app.inject({ method: 'GET', url: '/api/public/config' });
    jar.absorb(cfgRes.headers['set-cookie']);
    const csrf = cfgRes.json().csrfToken as string;

    const regRes = await built.app.inject({
      method: 'POST',
      url: '/api/auth/register',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: {
        name: 'Priya Sharma',
        email: 'priya@nsid.local',
        password: 'StrongPassword#2026',
      },
    });
    expect(regRes.statusCode).toBe(201);
    jar.absorb(regRes.headers['set-cookie']);

    // Enroll TOTP 2FA
    const setupRes = await built.app.inject({
      method: 'POST',
      url: '/api/account/2fa/setup',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: {},
    });
    expect(setupRes.statusCode).toBe(200);
    const { secret, qrSvg } = setupRes.json() as { secret: string; qrSvg: string };
    expect(qrSvg).toContain('<svg');

    const validTotp = generateTotpToken(secret);
    const confirmRes = await built.app.inject({
      method: 'POST',
      url: '/api/account/2fa/confirm',
      headers: { cookie: jar.header(), 'x-csrf-token': csrf },
      payload: { code: validTotp },
    });
    expect(confirmRes.statusCode).toBe(200);
    const recoveryCodes = confirmRes.json().recoveryCodes as string[];
    expect(recoveryCodes).toHaveLength(10);

    // Login again -> must require MFA!
    const { jar: jar2, csrf: csrf2, loginRes: mfaStep } = await loginAs(
      'priya@nsid.local',
      'StrongPassword#2026'
    );
    expect(mfaStep.statusCode).toBe(200);
    expect(mfaStep.json().mfaRequired).toBe(true);
    const mfaToken = mfaStep.json().mfaToken as string;

    // Complete MFA using a single-use recovery code
    const verifyMfa = await built.app.inject({
      method: 'POST',
      url: '/api/auth/mfa/verify',
      headers: { cookie: jar2.header(), 'x-csrf-token': csrf2 },
      payload: { mfaToken, code: recoveryCodes[0] },
    });
    expect(verifyMfa.statusCode).toBe(200);
    expect(verifyMfa.json().user.email).toBe('priya@nsid.local');

    // Brute-force 5 wrong passwords -> account locks (423)
    for (let i = 0; i < 5; i++) {
      const bad = await loginAs('priya@nsid.local', 'WrongPassword#999');
      expect(bad.loginRes.statusCode).toBe(401);
    }
    const locked = await loginAs('priya@nsid.local', 'StrongPassword#2026');
    expect(locked.loginRes.statusCode).toBe(423);
    expect(locked.loginRes.json().error).toBe('account_locked');
  });
});
