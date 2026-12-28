import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { AppContext } from '../context.js';
import { randomToken } from '../crypto/encryption.js';
import { enforceRateLimit, getClientIp, verifyCsrf } from '../middleware/security.js';
import { describeScope } from '../services/oidc.js';
import type { UserRow } from '../services/session.js';

interface AuthTransaction {
  txId: string;
  clientId: string;
  redirectUri: string;
  scopes: string[];
  state?: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  prompt: string[];
  maxAge?: number;
  loginHint?: string;
  accountSelected?: boolean;
  reauthenticatedAt?: number;
  createdAt: number;
}

function buildRedirectWithParams(baseUri: string, params: Record<string, string | undefined>): string {
  const url = new URL(baseUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') {
      url.searchParams.set(k, v);
    }
  }
  return url.toString();
}

function redirectOAuthError(
  reply: FastifyReply,
  redirectUri: string,
  error: string,
  description: string,
  state?: string
) {
  return reply.redirect(
    buildRedirectWithParams(redirectUri, {
      error,
      error_description: description,
      state,
    })
  );
}

function renderProviderErrorRedirect(reply: FastifyReply, error: string, description: string) {
  const params = new URLSearchParams({ error, error_description: description });
  return reply.redirect(`/oauth-error?${params.toString()}`);
}

export function registerOidcRoutes(app: FastifyInstance, ctx: AppContext): void {
  // 1. OpenID Connect Discovery 1.0 & OAuth 2.0 Authorization Server Metadata
  const discoveryHandler = async (_req: FastifyRequest, reply: FastifyReply) => {
    reply
      .header('Cache-Control', 'public, max-age=3600')
      .header('Access-Control-Allow-Origin', '*')
      .send(ctx.oidc.getDiscoveryDocument());
  };
  app.get('/.well-known/openid-configuration', discoveryHandler);
  app.get('/.well-known/oauth-authorization-server', discoveryHandler);

  // 2. JSON Web Key Set (JWKS)
  app.get('/oauth2/jwks.json', async (req, reply) => {
    const { jwks, etag } = await ctx.jwks.getPublicJwks();
    reply
      .header('Cache-Control', 'public, max-age=300')
      .header('Access-Control-Allow-Origin', '*')
      .header('ETag', etag);

    if (req.headers['if-none-match'] === etag) {
      return reply.code(304).send();
    }
    return reply.send(jwks);
  });

  // 3. Pushed Authorization Requests (RFC 9126)
  app.post('/oauth2/par', async (req, reply) => {
    const body = (req.body ?? {}) as Record<string, string>;
    const auth = await ctx.clients.authenticateClientRequest(req, body, { allowPublic: true });
    if (!auth) {
      return reply.code(401).send({
        error: 'invalid_client',
        error_description: 'Client authentication failed.',
      });
    }

    const { client } = auth;
    if (!body.redirect_uri || !client.redirectUris.includes(body.redirect_uri)) {
      return reply.code(400).send({
        error: 'invalid_request',
        error_description: 'Missing or unregistered redirect_uri.',
      });
    }
    if (body.response_type !== 'code') {
      return reply.code(400).send({
        error: 'unsupported_response_type',
        error_description: 'Only response_type=code is supported.',
      });
    }
    if (client.requirePkce && (!body.code_challenge || body.code_challenge_method !== 'S256')) {
      return reply.code(400).send({
        error: 'invalid_request',
        error_description: 'PKCE with code_challenge_method=S256 is required for this client.',
      });
    }

    const params: Record<string, string> = {};
    for (const key of [
      'response_type',
      'redirect_uri',
      'scope',
      'state',
      'nonce',
      'code_challenge',
      'code_challenge_method',
      'prompt',
      'max_age',
      'login_hint',
    ]) {
      if (typeof body[key] === 'string' && body[key].length > 0) {
        params[key] = body[key];
      }
    }

    const par = await ctx.oidc.createParRequest(client.clientId, params);
    return reply.code(201).send({
      request_uri: par.requestUri,
      expires_in: par.expiresIn,
    });
  });

  // Shared helper to process a validated AuthTransaction against current session & consent
  async function evaluateAuthTransaction(
    tx: AuthTransaction,
    req: FastifyRequest,
    reply: FastifyReply
  ) {
    const client = await ctx.clients.findByClientId(tx.clientId);
    if (!client || client.status !== 'active') {
      return renderProviderErrorRedirect(reply, 'unauthorized_client', 'Client application is disabled.');
    }

    const prompts = new Set(tx.prompt);
    const activeSession = await ctx.sessions.getActiveSession(req);
    const browserAccounts = await ctx.sessions.listBrowserAccounts(req);
    const nowSec = Math.floor(Date.now() / 1000);

    const forceLoginUnmet =
      prompts.has('login') && (!tx.reauthenticatedAt || !activeSession || activeSession.authTime < tx.reauthenticatedAt);
    const maxAgeExceeded =
      tx.maxAge !== undefined &&
      activeSession !== null &&
      nowSec - activeSession.authTime > tx.maxAge;
    const emailUnverifiedBlock =
      ctx.config.requireEmailVerificationForOidc &&
      activeSession !== null &&
      activeSession.user.email_verified !== 1;

    const needsLogin = !activeSession || forceLoginUnmet || maxAgeExceeded || emailUnverifiedBlock;

    // Silent auth (prompt=none)
    if (prompts.has('none')) {
      if (needsLogin || !activeSession) {
        return redirectOAuthError(
          reply,
          tx.redirectUri,
          'login_required',
          'User authentication is required.',
          tx.state
        );
      }
      const consented =
        client.isTrustedFirstParty ||
        (await ctx.oidc.hasConsent(activeSession.user.id, client.clientId, tx.scopes));
      if (!consented) {
        return redirectOAuthError(
          reply,
          tx.redirectUri,
          'consent_required',
          'User consent is required.',
          tx.state
        );
      }
      await ctx.cache.del(`auth_tx:${tx.txId}`);
      const code = await ctx.oidc.issueAuthorizationCode({
        clientId: client.clientId,
        userId: activeSession.user.id,
        redirectUri: tx.redirectUri,
        scope: tx.scopes.join(' '),
        codeChallenge: tx.codeChallenge,
        codeChallengeMethod: tx.codeChallengeMethod,
        nonce: tx.nonce,
        authTime: activeSession.authTime,
        amr: activeSession.amr,
      });
      ctx.metrics.inc('nsid_oauth_authorize_total', { mode: 'silent' });
      return reply.redirect(buildRedirectWithParams(tx.redirectUri, { code, state: tx.state }));
    }

    // Account chooser (prompt=select_account)
    if (prompts.has('select_account') && !tx.accountSelected) {
      await ctx.cache.set(`auth_tx:${tx.txId}`, JSON.stringify(tx), 600);
      return reply.redirect(`/select-account?tx=${encodeURIComponent(tx.txId)}`);
    }

    // Interactive login required
    if (needsLogin || !activeSession) {
      if (prompts.has('login') && !tx.reauthenticatedAt) {
        tx.reauthenticatedAt = nowSec;
      }
      await ctx.cache.set(`auth_tx:${tx.txId}`, JSON.stringify(tx), 600);
      if (browserAccounts.length > 0 && !prompts.has('login') && !maxAgeExceeded && !tx.accountSelected) {
        return reply.redirect(`/select-account?tx=${encodeURIComponent(tx.txId)}`);
      }
      const loginParams = new URLSearchParams({ tx: tx.txId });
      if (tx.loginHint) loginParams.set('login_hint', tx.loginHint);
      return reply.redirect(`/login?${loginParams.toString()}`);
    }

    // Check consent
    const hasConsent = await ctx.oidc.hasConsent(activeSession.user.id, client.clientId, tx.scopes);
    const skipConsent = client.isTrustedFirstParty && !prompts.has('consent');
    if (!skipConsent && (prompts.has('consent') || !hasConsent)) {
      await ctx.cache.set(`auth_tx:${tx.txId}`, JSON.stringify(tx), 600);
      return reply.redirect(`/consent?tx=${encodeURIComponent(tx.txId)}`);
    }

    // Issue code and redirect back to Relying Party
    await ctx.cache.del(`auth_tx:${tx.txId}`);
    const code = await ctx.oidc.issueAuthorizationCode({
      clientId: client.clientId,
      userId: activeSession.user.id,
      redirectUri: tx.redirectUri,
      scope: tx.scopes.join(' '),
      codeChallenge: tx.codeChallenge,
      codeChallengeMethod: tx.codeChallengeMethod,
      nonce: tx.nonce,
      authTime: activeSession.authTime,
      amr: activeSession.amr,
    });

    await ctx.audit.log({
      eventType: 'oauth.authorize.code_issued',
      actorUserId: activeSession.user.id,
      clientId: client.clientId,
      ipAddress: getClientIp(req),
      userAgent: String(req.headers['user-agent'] ?? ''),
      metadata: { scope: tx.scopes.join(' ') },
    });
    ctx.metrics.inc('nsid_oauth_authorize_total', { mode: 'interactive' });

    return reply.redirect(buildRedirectWithParams(tx.redirectUri, { code, state: tx.state }));
  }

  // 4. Authorization Endpoint (GET & POST)
  const authorizeHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    const rawParams = (
      req.method === 'POST' ? (req.body ?? {}) : (req.query ?? {})
    ) as Record<string, string | undefined>;

    const clientId = rawParams.client_id;
    if (!clientId) {
      return renderProviderErrorRedirect(reply, 'invalid_request', 'Missing client_id parameter.');
    }

    const client = await ctx.clients.findByClientId(clientId);
    if (!client || client.status !== 'active') {
      return renderProviderErrorRedirect(
        reply,
        'unauthorized_client',
        'Unknown or suspended client_id.'
      );
    }

    // Resolve Pushed Authorization Request (PAR) if request_uri provided
    let params: Record<string, string | undefined> = { ...rawParams };
    if (rawParams.request_uri) {
      const parParams = await ctx.oidc.consumeParRequest(rawParams.request_uri, client.clientId);
      if (!parParams) {
        return renderProviderErrorRedirect(
          reply,
          'invalid_request_uri',
          'Invalid, expired, or already used request_uri.'
        );
      }
      params = { ...parParams, client_id: client.clientId };
    }

    // SECURITY CRITICAL: Validate exact redirect_uri BEFORE issuing any redirect!
    const redirectUri = params.redirect_uri;
    if (!redirectUri || !client.redirectUris.includes(redirectUri)) {
      return renderProviderErrorRedirect(
        reply,
        'invalid_redirect_uri',
        'The redirect_uri is missing or does not exactly match any registered URI for this client.'
      );
    }

    const state = params.state;

    if (!client.grantTypes.includes('authorization_code')) {
      return redirectOAuthError(
        reply,
        redirectUri,
        'unauthorized_client',
        'Client is not authorized for authorization_code flow.',
        state
      );
    }

    if (params.response_type !== 'code') {
      return redirectOAuthError(
        reply,
        redirectUri,
        'unsupported_response_type',
        'Only response_type=code is supported.',
        state
      );
    }

    // Validate PKCE
    const codeChallenge = params.code_challenge;
    const codeChallengeMethod = params.code_challenge_method ?? (codeChallenge ? 'plain' : undefined);
    if (codeChallenge && codeChallengeMethod !== 'S256') {
      return redirectOAuthError(
        reply,
        redirectUri,
        'invalid_request',
        'Only PKCE code_challenge_method=S256 is accepted.',
        state
      );
    }
    if (client.requirePkce && !codeChallenge) {
      return redirectOAuthError(
        reply,
        redirectUri,
        'invalid_request',
        'PKCE code_challenge (S256) is required for this client.',
        state
      );
    }

    // Validate scopes
    const requestedScopes = (params.scope ?? 'openid').split(/\s+/).filter(Boolean);
    const allowedSet = new Set(client.allowedScopes);
    const invalidScopes = requestedScopes.filter((s) => !allowedSet.has(s));
    if (requestedScopes.length === 0 || invalidScopes.length > 0) {
      return redirectOAuthError(
        reply,
        redirectUri,
        'invalid_scope',
        `Unsupported or disallowed scope(s): ${invalidScopes.join(', ')}`,
        state
      );
    }

    // Validate prompt combinations
    const prompts = (params.prompt ?? '').split(/\s+/).filter(Boolean);
    if (prompts.includes('none') && prompts.length > 1) {
      return redirectOAuthError(
        reply,
        redirectUri,
        'invalid_request',
        'prompt=none cannot be combined with other prompt values.',
        state
      );
    }

    // Validate max_age
    let maxAge: number | undefined;
    if (params.max_age !== undefined && params.max_age !== '') {
      const parsedMaxAge = Number(params.max_age);
      if (!Number.isFinite(parsedMaxAge) || parsedMaxAge < 0) {
        return redirectOAuthError(
          reply,
          redirectUri,
          'invalid_request',
          'Invalid max_age parameter.',
          state
        );
      }
      maxAge = Math.floor(parsedMaxAge);
    }

    const tx: AuthTransaction = {
      txId: randomToken(24),
      clientId: client.clientId,
      redirectUri,
      scopes: Array.from(new Set(requestedScopes)),
      state,
      nonce: params.nonce,
      codeChallenge,
      codeChallengeMethod,
      prompt: prompts,
      maxAge,
      loginHint: params.login_hint,
      createdAt: Date.now(),
    };

    return evaluateAuthTransaction(tx, req, reply);
  };

  app.get('/oauth2/authorize', authorizeHandler);
  app.post('/oauth2/authorize', authorizeHandler);

  // Resume authorization transaction after interactive login / account switch
  app.get('/oauth2/authorize/resume', async (req, reply) => {
    const query = req.query as { tx?: string; selected?: string };
    if (!query.tx) {
      return renderProviderErrorRedirect(reply, 'invalid_request', 'Missing authorization transaction.');
    }
    const raw = await ctx.cache.get(`auth_tx:${query.tx}`);
    if (!raw) {
      return renderProviderErrorRedirect(
        reply,
        'invalid_request',
        'Authorization session expired. Please restart sign-in from the application.'
      );
    }
    const tx = JSON.parse(raw) as AuthTransaction;
    if (query.selected === '1') {
      tx.accountSelected = true;
    }
    return evaluateAuthTransaction(tx, req, reply);
  });

  // Fetch OAuth transaction details for Login / Account Chooser / Consent UI
  app.get('/api/oauth/tx/:txId', async (req, reply) => {
    const { txId } = req.params as { txId: string };
    const raw = await ctx.cache.get(`auth_tx:${txId}`);
    if (!raw) {
      return reply.code(404).send({
        error: 'tx_not_found',
        error_description: 'Authorization request expired or not found.',
      });
    }
    const tx = JSON.parse(raw) as AuthTransaction;
    const client = await ctx.clients.findByClientId(tx.clientId);
    if (!client) {
      return reply.code(404).send({ error: 'client_not_found' });
    }
    const session = await ctx.sessions.getActiveSession(req);
    return reply.send({
      txId: tx.txId,
      scopes: tx.scopes.map(describeScope),
      loginHint: tx.loginHint ?? null,
      prompt: tx.prompt,
      client: {
        clientId: client.clientId,
        name: client.name,
        description: client.description,
        logoUrl: client.logoUrl,
        homepageUrl: client.homepageUrl,
        privacyUrl: client.privacyUrl,
        tosUrl: client.tosUrl,
        isVerified: client.isVerified,
        isTrustedFirstParty: client.isTrustedFirstParty,
      },
      user: session
        ? {
            id: session.user.id,
            email: session.user.email,
            name: session.user.name,
            picture: session.user.picture,
          }
        : null,
    });
  });

  // Consent decision endpoint (Approve / Deny)
  app.post('/api/oauth/consent', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) {
      return reply.code(401).send({ error: 'unauthenticated' });
    }

    const body = (req.body ?? {}) as {
      txId?: string;
      decision?: 'approve' | 'deny';
      remember?: boolean;
    };
    if (!body.txId || (body.decision !== 'approve' && body.decision !== 'deny')) {
      return reply.code(400).send({ error: 'invalid_request' });
    }

    const raw = await ctx.cache.get(`auth_tx:${body.txId}`);
    if (!raw) {
      return reply.code(404).send({
        error: 'tx_expired',
        error_description: 'Authorization request expired.',
      });
    }

    const tx = JSON.parse(raw) as AuthTransaction;
    await ctx.cache.del(`auth_tx:${body.txId}`);

    if (body.decision === 'deny') {
      await ctx.audit.log({
        eventType: 'oauth.consent.denied',
        actorUserId: session.user.id,
        clientId: tx.clientId,
        ipAddress: getClientIp(req),
        userAgent: String(req.headers['user-agent'] ?? ''),
      });
      return reply.send({
        redirectUrl: buildRedirectWithParams(tx.redirectUri, {
          error: 'access_denied',
          error_description: 'The user denied the authorization request.',
          state: tx.state,
        }),
      });
    }

    if (body.remember !== false) {
      await ctx.oidc.saveConsent(session.user.id, tx.clientId, tx.scopes);
    }

    const code = await ctx.oidc.issueAuthorizationCode({
      clientId: tx.clientId,
      userId: session.user.id,
      redirectUri: tx.redirectUri,
      scope: tx.scopes.join(' '),
      codeChallenge: tx.codeChallenge,
      codeChallengeMethod: tx.codeChallengeMethod,
      nonce: tx.nonce,
      authTime: session.authTime,
      amr: session.amr,
    });

    await ctx.audit.log({
      eventType: 'oauth.consent.approved',
      actorUserId: session.user.id,
      clientId: tx.clientId,
      ipAddress: getClientIp(req),
      userAgent: String(req.headers['user-agent'] ?? ''),
      metadata: { scopes: tx.scopes },
    });
    ctx.metrics.inc('nsid_oauth_authorize_total', { mode: 'consent' });

    return reply.send({
      redirectUrl: buildRedirectWithParams(tx.redirectUri, {
        code,
        state: tx.state,
      }),
    });
  });

  // 5. Token Endpoint (POST /oauth2/token)
  app.post('/oauth2/token', async (req, reply) => {
    const body = (req.body ?? {}) as Record<string, string | undefined>;
    const ip = getClientIp(req);
    const ua = String(req.headers['user-agent'] ?? '');

    const auth = await ctx.clients.authenticateClientRequest(req, body, { allowPublic: true });
    if (!auth) {
      reply.header('WWW-Authenticate', 'Basic realm="NSID"');
      ctx.metrics.inc('nsid_oauth_token_total', { grant_type: body.grant_type ?? 'unknown', outcome: 'invalid_client' });
      return reply.code(401).send({
        error: 'invalid_client',
        error_description: 'Client authentication failed.',
      });
    }

    const { client } = auth;
    const rlOk = await enforceRateLimit(
      ctx.cache,
      ctx.metrics,
      reply,
      'token',
      `${client.clientId}:${ip}`,
      ctx.config.rateLimitTokenMax,
      ctx.config.rateLimitTokenWindowSec
    );
    if (!rlOk) return;

    const grantType = body.grant_type;
    if (!grantType) {
      return reply.code(400).send({
        error: 'invalid_request',
        error_description: 'Missing grant_type parameter.',
      });
    }

    if (grantType === 'authorization_code') {
      if (!body.code || !body.redirect_uri) {
        return reply.code(400).send({
          error: 'invalid_request',
          error_description: 'code and redirect_uri are required.',
        });
      }
      const result = await ctx.oidc.exchangeAuthorizationCode({
        client,
        code: body.code,
        redirectUri: body.redirect_uri,
        codeVerifier: body.code_verifier,
        ipAddress: ip,
        userAgent: ua,
      });
      ctx.metrics.inc('nsid_oauth_token_total', {
        grant_type: grantType,
        outcome: result.ok ? 'success' : result.error,
      });
      if (!result.ok) {
        return reply.code(400).send({ error: result.error, error_description: result.description });
      }
      return reply.send(result.data);
    }

    if (grantType === 'refresh_token') {
      if (!body.refresh_token) {
        return reply.code(400).send({
          error: 'invalid_request',
          error_description: 'refresh_token is required.',
        });
      }
      const result = await ctx.oidc.exchangeRefreshToken({
        client,
        refreshToken: body.refresh_token,
        requestedScope: body.scope,
        ipAddress: ip,
        userAgent: ua,
      });
      ctx.metrics.inc('nsid_oauth_token_total', {
        grant_type: grantType,
        outcome: result.ok ? 'success' : result.error,
      });
      if (!result.ok) {
        return reply.code(400).send({ error: result.error, error_description: result.description });
      }
      return reply.send(result.data);
    }

    if (grantType === 'client_credentials') {
      const result = await ctx.oidc.issueClientCredentialsToken(client, body.scope, ip, ua);
      ctx.metrics.inc('nsid_oauth_token_total', {
        grant_type: grantType,
        outcome: result.ok ? 'success' : result.error,
      });
      if (!result.ok) {
        return reply.code(400).send({ error: result.error, error_description: result.description });
      }
      return reply.send(result.data);
    }

    if (grantType === 'urn:ietf:params:oauth:grant-type:device_code') {
      if (!body.device_code) {
        return reply.code(400).send({
          error: 'invalid_request',
          error_description: 'device_code is required.',
        });
      }
      const result = await ctx.oidc.exchangeDeviceCode({
        client,
        deviceCode: body.device_code,
        ipAddress: ip,
        userAgent: ua,
      });
      ctx.metrics.inc('nsid_oauth_token_total', {
        grant_type: 'device_code',
        outcome: result.ok ? 'success' : result.error,
      });
      if (!result.ok) {
        return reply.code(400).send({ error: result.error, error_description: result.description });
      }
      return reply.send(result.data);
    }

    return reply.code(400).send({
      error: 'unsupported_grant_type',
      error_description: `Grant type "${grantType}" is not supported.`,
    });
  });

  // 6. UserInfo Endpoint (GET & POST /oauth2/userinfo)
  const userInfoHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    const authHeader = req.headers.authorization;
    const token =
      authHeader && authHeader.toLowerCase().startsWith('bearer ')
        ? authHeader.slice(7).trim()
        : undefined;

    if (!token) {
      reply.header('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Missing Bearer token"');
      return reply.code(401).send({ error: 'invalid_token' });
    }

    const payload = await ctx.oidc.verifyAccessToken(token);
    if (!payload) {
      reply.header('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Invalid or revoked token"');
      return reply.code(401).send({ error: 'invalid_token' });
    }

    const scopes = (payload.scope ?? '').split(/\s+/).filter(Boolean);
    if (!scopes.includes('openid')) {
      reply.header('WWW-Authenticate', 'Bearer error="insufficient_scope", scope="openid"');
      return reply.code(403).send({
        error: 'insufficient_scope',
        error_description: 'Access token does not include the openid scope.',
      });
    }

    const client = await ctx.clients.findByClientId(payload.client_id);
    if (!client || client.status !== 'active') {
      return reply.code(401).send({ error: 'invalid_token' });
    }

    // Resolve user (for pairwise sub, look up via refresh/auth grant or direct user id for public sub)
    let user: UserRow | null = null;
    if (client.subjectType === 'public') {
      user = await ctx.db.queryOne<UserRow>(
        `SELECT * FROM users WHERE id = $1 AND status = 'active'`,
        [payload.sub]
      );
    } else if (payload.grant_id) {
      const grant = await ctx.db.queryOne<{ user_id: string }>(
        `SELECT user_id FROM authorization_codes WHERE grant_id = $1 LIMIT 1`,
        [payload.grant_id]
      );
      if (grant) {
        user = await ctx.db.queryOne<UserRow>(
          `SELECT * FROM users WHERE id = $1 AND status = 'active'`,
          [grant.user_id]
        );
      }
    }

    if (!user) {
      reply.header('WWW-Authenticate', 'Bearer error="invalid_token"');
      return reply.code(401).send({ error: 'invalid_token' });
    }

    reply.header('Access-Control-Allow-Origin', '*');
    return reply.send(ctx.oidc.buildUserClaims(user, client, scopes));
  };
  app.get('/oauth2/userinfo', userInfoHandler);
  app.post('/oauth2/userinfo', userInfoHandler);

  // 7. Token Introspection (RFC 7662)
  app.post('/oauth2/introspect', async (req, reply) => {
    const body = (req.body ?? {}) as Record<string, string | undefined>;
    const auth = await ctx.clients.authenticateClientRequest(req, body, { allowPublic: false });
    if (!auth) {
      reply.header('WWW-Authenticate', 'Basic realm="NSID"');
      return reply.code(401).send({ error: 'invalid_client' });
    }

    if (!body.token) {
      return reply.code(400).send({ error: 'invalid_request', error_description: 'Missing token.' });
    }

    const payload = await ctx.oidc.verifyAccessToken(body.token);
    // Strict cross-client isolation: only owning client (or audience member) may inspect active claims
    if (!payload) {
      return reply.send({ active: false });
    }
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (payload.client_id !== auth.client.clientId && !audList.includes(auth.client.clientId)) {
      return reply.send({ active: false });
    }

    return reply.send({
      active: true,
      scope: payload.scope,
      client_id: payload.client_id,
      sub: payload.sub,
      aud: payload.aud,
      iss: payload.iss,
      exp: payload.exp,
      iat: payload.iat,
      jti: payload.jti,
      token_type: 'Bearer',
    });
  });

  // 8. Token Revocation (RFC 7009)
  app.post('/oauth2/revoke', async (req, reply) => {
    const body = (req.body ?? {}) as Record<string, string | undefined>;
    const auth = await ctx.clients.authenticateClientRequest(req, body, { allowPublic: true });
    if (!auth) {
      reply.header('WWW-Authenticate', 'Basic realm="NSID"');
      return reply.code(401).send({ error: 'invalid_client' });
    }
    if (!body.token) {
      return reply.code(400).send({ error: 'invalid_request', error_description: 'Missing token.' });
    }

    await ctx.oidc.revokeToken(body.token, auth.client.clientId);
    await ctx.audit.log({
      eventType: 'oauth.token.revoked',
      clientId: auth.client.clientId,
      ipAddress: getClientIp(req),
      userAgent: String(req.headers['user-agent'] ?? ''),
    });

    // RFC 7009 §2.2: Always return 200 OK
    return reply.code(200).send({ revoked: true });
  });

  // 9. RP-Initiated Logout (OIDC Session Management)
  const logoutHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    const params = (
      req.method === 'POST' ? (req.body ?? {}) : (req.query ?? {})
    ) as Record<string, string | undefined>;

    const idTokenHint = params.id_token_hint;
    const postLogoutUri = params.post_logout_redirect_uri;
    const state = params.state;
    let clientId = params.client_id;
    let hintVerified = false;

    if (idTokenHint) {
      try {
        const { payload } = await ctx.jwks.verifyJwt(idTokenHint, { ignoreExpiration: true });
        const aud = typeof payload.aud === 'string' ? payload.aud : Array.isArray(payload.aud) ? payload.aud[0] : undefined;
        if (aud) {
          clientId = clientId ?? aud;
          hintVerified = true;
        }
      } catch {
        hintVerified = false;
      }
    }

    let validatedRedirect: string | null = null;
    if (postLogoutUri && clientId) {
      const client = await ctx.clients.findByClientId(clientId);
      if (client && client.postLogoutRedirectUris.includes(postLogoutUri)) {
        validatedRedirect = postLogoutUri;
      }
    }

    if (hintVerified) {
      await ctx.sessions.revokeCurrentSession(req, reply);
      if (validatedRedirect) {
        return reply.redirect(buildRedirectWithParams(validatedRedirect, { state }));
      }
      return reply.redirect('/login?logged_out=1');
    }

    // Without valid id_token_hint, require user confirmation to mitigate Logout CSRF
    const confirmParams = new URLSearchParams();
    if (validatedRedirect) confirmParams.set('post_logout_redirect_uri', validatedRedirect);
    if (state) confirmParams.set('state', state);
    return reply.redirect(`/logout-confirm?${confirmParams.toString()}`);
  };
  app.get('/oauth2/logout', logoutHandler);
  app.post('/oauth2/logout', logoutHandler);

  // 10. Device Authorization Grant (RFC 8628)
  app.post('/oauth2/device_authorization', async (req, reply) => {
    const body = (req.body ?? {}) as Record<string, string | undefined>;
    const auth = await ctx.clients.authenticateClientRequest(req, body, { allowPublic: true });
    if (!auth) {
      return reply.code(401).send({ error: 'invalid_client' });
    }
    const { client } = auth;
    if (!client.grantTypes.includes('urn:ietf:params:oauth:grant-type:device_code')) {
      return reply.code(400).send({
        error: 'unauthorized_client',
        error_description: 'Client is not authorized for Device Authorization Grant.',
      });
    }

    const requestedScopes = (body.scope ?? 'openid profile email').split(/\s+/).filter(Boolean);
    const allowedSet = new Set(client.allowedScopes);
    if (!requestedScopes.every((s) => allowedSet.has(s))) {
      return reply.code(400).send({ error: 'invalid_scope' });
    }

    const result = await ctx.oidc.createDeviceAuthorization(client, requestedScopes);
    return reply.send(result);
  });

  // Device Verification UI lookup & decision APIs
  app.get('/api/oauth/device/:userCode', async (req, reply) => {
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const { userCode } = req.params as { userCode: string };
    const normalized = userCode.trim().toUpperCase();
    const row = await ctx.db.queryOne<{
      user_code: string;
      client_id: string;
      scope: string;
      status: string;
      expires_at: number;
    }>(`SELECT user_code, client_id, scope, status, expires_at FROM device_codes WHERE user_code = $1`, [
      normalized,
    ]);

    if (!row || row.status !== 'pending' || Number(row.expires_at) <= Date.now()) {
      return reply.code(404).send({
        error: 'invalid_code',
        error_description: 'Device code is invalid or expired.',
      });
    }

    const client = await ctx.clients.findByClientId(row.client_id);
    if (!client) return reply.code(404).send({ error: 'client_not_found' });

    return reply.send({
      userCode: row.user_code,
      scopes: row.scope.split(/\s+/).filter(Boolean).map(describeScope),
      client: {
        clientId: client.clientId,
        name: client.name,
        description: client.description,
        isVerified: client.isVerified,
      },
    });
  });

  app.post('/api/oauth/device/decision', async (req, reply) => {
    if (!verifyCsrf(req, reply)) return;
    const session = await ctx.sessions.getActiveSession(req);
    if (!session) return reply.code(401).send({ error: 'unauthenticated' });

    const body = (req.body ?? {}) as { userCode?: string; decision?: 'approve' | 'deny' };
    if (!body.userCode || (body.decision !== 'approve' && body.decision !== 'deny')) {
      return reply.code(400).send({ error: 'invalid_request' });
    }

    const normalized = body.userCode.trim().toUpperCase();
    const res = await ctx.db.execute(
      `UPDATE device_codes SET status = $1, user_id = $2 WHERE user_code = $3 AND status = 'pending' AND expires_at > $4`,
      [body.decision === 'approve' ? 'approved' : 'denied', session.user.id, normalized, Date.now()]
    );
    if (res.rowCount === 0) {
      return reply.code(404).send({ error: 'invalid_code', error_description: 'Device code expired or already handled.' });
    }
    return reply.send({ status: body.decision === 'approve' ? 'approved' : 'denied' });
  });

  // 11. Dynamic Client Registration (RFC 7591 — optional, admin-gated)
  app.post('/oauth2/register', async (req, reply) => {
    if (!ctx.config.allowDynamicClientRegistration) {
      return reply.code(403).send({
        error: 'registration_disabled',
        error_description: 'Dynamic Client Registration is disabled by server policy.',
      });
    }
    const session = await ctx.sessions.getActiveSession(req);
    if (!session || session.user.role !== 'admin') {
      return reply.code(401).send({ error: 'invalid_token' });
    }

    const body = (req.body ?? {}) as {
      client_name?: string;
      redirect_uris?: string[];
      grant_types?: string[];
      scope?: string;
      token_endpoint_auth_method?: string;
    };

    if (!body.client_name || !Array.isArray(body.redirect_uris) || body.redirect_uris.length === 0) {
      return reply.code(400).send({
        error: 'invalid_client_metadata',
        error_description: 'client_name and redirect_uris are required.',
      });
    }

    try {
      const clientType = body.token_endpoint_auth_method === 'none' ? 'spa' : 'web';
      const { client, plainSecret } = await ctx.clients.createClient({
        ownerUserId: session.user.id,
        name: body.client_name,
        clientType,
        redirectUris: body.redirect_uris,
        grantTypes: body.grant_types,
        allowedScopes: body.scope ? body.scope.split(/\s+/).filter(Boolean) : undefined,
      });
      return reply.code(201).send({
        client_id: client.clientId,
        client_secret: plainSecret ?? undefined,
        client_id_issued_at: Math.floor(client.createdAt / 1000),
        client_name: client.name,
        redirect_uris: client.redirectUris,
        grant_types: client.grantTypes,
        token_endpoint_auth_method: client.isPublic ? 'none' : 'client_secret_basic',
      });
    } catch (err) {
      return reply.code(400).send({
        error: 'invalid_client_metadata',
        error_description: err instanceof Error ? err.message : 'Invalid client metadata.',
      });
    }
  });
}
