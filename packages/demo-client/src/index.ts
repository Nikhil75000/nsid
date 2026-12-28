import crypto from 'node:crypto';
import fastifyCookie from '@fastify/cookie';
import Fastify from 'fastify';
import { createRemoteJWKSet, decodeProtectedHeader, jwtVerify } from 'jose';

const PORT = Number(process.env.DEMO_PORT ?? 4100);
const HOST = process.env.DEMO_HOST ?? '0.0.0.0';
const PUBLIC_ISSUER_URL = (process.env.PUBLIC_ISSUER_URL ?? process.env.ISSUER_URL ?? 'http://localhost:4000').replace(/\/+$/, '');
const INTERNAL_ISSUER_URL = (process.env.INTERNAL_ISSUER_URL ?? PUBLIC_ISSUER_URL).replace(/\/+$/, '');
const DEMO_ORIGIN = (process.env.DEMO_CLIENT_ORIGIN ?? `http://localhost:${PORT}`).replace(/\/+$/, '');
const CLIENT_ID = process.env.DEMO_CLIENT_ID ?? 'nsid_cli_demo_app';
const CLIENT_SECRET = process.env.DEMO_CLIENT_SECRET ?? 'nsid_sec_demo_local_secret_2026';
const PROVIDER_NAME = process.env.PROVIDER_NAME ?? 'NSID';

interface DemoSession {
  idToken: string;
  accessToken: string;
  refreshToken?: string;
  idHeader: Record<string, unknown>;
  idClaims: Record<string, unknown>;
  userInfo: Record<string, unknown>;
  refreshCount: number;
  issuedAt: string;
}

const pendingFlows = new Map<string, { codeVerifier: string; nonce: string; createdAt: number }>();
const sessions = new Map<string, DemoSession>();

function escHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderPage(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escHtml(title)}</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, system-ui, sans-serif; background: #0f172a; color: #f8fafc; min-height: 100vh; padding: 32px 16px; }
    .container { max-width: 920px; margin: 0 auto; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 28px; margin-bottom: 20px; }
    h1 { margin: 0 0 8px; font-size: 26px; }
    h2 { margin: 0 0 12px; font-size: 16px; color: #93c5fd; }
    p { color: #cbd5e1; line-height: 1.6; }
    .btn { display: inline-flex; align-items: center; gap: 8px; background: #2563eb; color: #fff; padding: 12px 20px; border-radius: 10px; text-decoration: none; font-weight: 600; font-size: 14px; border: 0; cursor: pointer; }
    .btn:hover { background: #1d4ed8; }
    .btn-sec { background: #334155; }
    .btn-sec:hover { background: #475569; }
    .btn-danger { background: #dc2626; }
    .btn-danger:hover { background: #b91c1c; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 16px; }
    .badge { display: inline-block; background: #064e3b; color: #6ee7b7; border: 1px solid #059669; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    pre { background: #020617; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; overflow-x: auto; font-size: 12px; color: #e2e8f0; line-height: 1.5; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  </style>
</head>
<body>
  <div class="container">${body}</div>
</body>
</html>`;
}

async function main() {
  const app = Fastify({ logger: true });
  await app.register(fastifyCookie);

  const jwks = createRemoteJWKSet(new URL(`${INTERNAL_ISSUER_URL}/oauth2/jwks.json`));

  app.get('/', async (req, reply) => {
    const sid = req.cookies?.demo_sid;
    const session = sid ? sessions.get(sid) : undefined;

    if (!session) {
      return reply.type('text/html').send(
        renderPage(
          `${PROVIDER_NAME} Demo Relying Party`,
          `<div class="card">
            <h1>${escHtml(PROVIDER_NAME)} Demo Relying Party App</h1>
            <p>This standalone application demonstrates standard <strong>OpenID Connect 1.0 Authorization Code + PKCE (S256)</strong> with live asymmetric JWKS <code>id_token</code> verification against <code>${escHtml(PUBLIC_ISSUER_URL)}</code>.</p>
            <div class="row">
              <a class="btn" href="/login">Sign in with ${escHtml(PROVIDER_NAME)}</a>
              <a class="btn btn-sec" href="/login?prompt=select_account">Choose Account</a>
              <a class="btn btn-sec" href="/login?prompt=consent">Force Consent Screen</a>
              <a class="btn btn-sec" href="${escHtml(PUBLIC_ISSUER_URL)}" target="_blank">Open ${escHtml(PROVIDER_NAME)} Console</a>
            </div>
          </div>`
        )
      );
    }

    return reply.type('text/html').send(
      renderPage(
        `Signed in — ${PROVIDER_NAME} Demo`,
        `<div class="card">
          <span class="badge">✓ ID Token Cryptographically Verified via Live JWKS</span>
          <h1 style="margin-top:12px;">Welcome, ${escHtml(String(session.userInfo.name ?? session.idClaims.sub))}</h1>
          <p>Signed in via <strong>${escHtml(PROVIDER_NAME)}</strong> · Refreshes completed: <strong>${session.refreshCount}</strong> · Last issued: <code>${escHtml(session.issuedAt)}</code></p>
          <div class="row">
            ${session.refreshToken ? '<form method="post" action="/refresh"><button class="btn" type="submit">Rotate Refresh Token</button></form>' : ''}
            <a class="btn btn-sec" href="/login?prompt=select_account">Switch Account</a>
            <a class="btn btn-danger" href="/logout">Sign Out (RP-Initiated Logout)</a>
          </div>
        </div>
        <div class="card">
          <h2>Verified ID Token Header &amp; Claims</h2>
          <pre><code>${escHtml(JSON.stringify({ header: session.idHeader, payload: session.idClaims }, null, 2))}</code></pre>
        </div>
        <div class="card">
          <h2>Live /oauth2/userinfo Response</h2>
          <pre><code>${escHtml(JSON.stringify(session.userInfo, null, 2))}</code></pre>
        </div>`
      )
    );
  });

  app.get('/login', async (req, reply) => {
    const query = req.query as { prompt?: string };
    const state = crypto.randomBytes(24).toString('base64url');
    const nonce = crypto.randomBytes(24).toString('base64url');
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

    pendingFlows.set(state, { codeVerifier, nonce, createdAt: Date.now() });

    const authUrl = new URL(`${PUBLIC_ISSUER_URL}/oauth2/authorize`);
    authUrl.searchParams.set('client_id', CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', `${DEMO_ORIGIN}/callback`);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('scope', 'openid profile email phone offline_access');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    if (query.prompt) {
      authUrl.searchParams.set('prompt', query.prompt);
    }

    return reply.redirect(authUrl.toString());
  });

  app.get('/callback', async (req, reply) => {
    const query = req.query as { code?: string; state?: string; error?: string; error_description?: string };

    if (query.error) {
      return reply.code(400).type('text/html').send(
        renderPage(
          'OAuth Error',
          `<div class="card"><h1>Authorization Denied / Failed</h1><p><code>${escHtml(query.error)}</code>: ${escHtml(query.error_description ?? '')}</p><a class="btn" href="/">Back Home</a></div>`
        )
      );
    }

    if (!query.code || !query.state) {
      return reply.code(400).send('Missing code or state');
    }

    const flow = pendingFlows.get(query.state);
    pendingFlows.delete(query.state);
    if (!flow) {
      return reply.code(400).send('Invalid or expired OAuth state (CSRF protection triggered)');
    }

    // Exchange authorization code for tokens
    const tokenRes = await fetch(`${INTERNAL_ISSUER_URL}/oauth2/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: query.code,
        redirect_uri: `${DEMO_ORIGIN}/callback`,
        code_verifier: flow.codeVerifier,
      }),
    });

    const tokenData = (await tokenRes.json()) as Record<string, unknown>;
    if (!tokenRes.ok || typeof tokenData.id_token !== 'string' || typeof tokenData.access_token !== 'string') {
      return reply.code(400).type('text/html').send(
        renderPage(
          'Token Exchange Error',
          `<div class="card"><h1>Token Exchange Failed</h1><pre><code>${escHtml(JSON.stringify(tokenData, null, 2))}</code></pre><a class="btn" href="/">Back Home</a></div>`
        )
      );
    }

    // Cryptographically verify ID Token against NSID's JWKS endpoint
    const verified = await jwtVerify(tokenData.id_token, jwks, {
      issuer: PUBLIC_ISSUER_URL,
      audience: CLIENT_ID,
    });
    if (verified.payload.nonce !== flow.nonce) {
      return reply.code(400).send('ID Token nonce mismatch (replay protection triggered)');
    }

    // Call /oauth2/userinfo
    const uiRes = await fetch(`${INTERNAL_ISSUER_URL}/oauth2/userinfo`, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const userInfo = (await uiRes.json()) as Record<string, unknown>;

    const sid = crypto.randomBytes(24).toString('base64url');
    sessions.set(sid, {
      idToken: tokenData.id_token,
      accessToken: tokenData.access_token,
      refreshToken: typeof tokenData.refresh_token === 'string' ? tokenData.refresh_token : undefined,
      idHeader: decodeProtectedHeader(tokenData.id_token) as Record<string, unknown>,
      idClaims: verified.payload as Record<string, unknown>,
      userInfo,
      refreshCount: 0,
      issuedAt: new Date().toISOString(),
    });

    reply.setCookie('demo_sid', sid, { path: '/', httpOnly: true, sameSite: 'lax' });
    return reply.redirect('/');
  });

  app.post('/refresh', async (req, reply) => {
    const sid = req.cookies?.demo_sid;
    const session = sid ? sessions.get(sid) : undefined;
    if (!session?.refreshToken) return reply.redirect('/');

    const tokenRes = await fetch(`${INTERNAL_ISSUER_URL}/oauth2/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')}`,
      },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: session.refreshToken,
      }),
    });

    const data = (await tokenRes.json()) as Record<string, unknown>;
    if (!tokenRes.ok || typeof data.access_token !== 'string') {
      sessions.delete(sid!);
      reply.clearCookie('demo_sid', { path: '/' });
      return reply.redirect('/');
    }

    session.accessToken = data.access_token;
    if (typeof data.refresh_token === 'string') session.refreshToken = data.refresh_token;
    if (typeof data.id_token === 'string') {
      const verified = await jwtVerify(data.id_token, jwks, {
        issuer: PUBLIC_ISSUER_URL,
        audience: CLIENT_ID,
      });
      session.idToken = data.id_token;
      session.idHeader = decodeProtectedHeader(data.id_token) as Record<string, unknown>;
      session.idClaims = verified.payload as Record<string, unknown>;
    }
    session.refreshCount += 1;
    session.issuedAt = new Date().toISOString();

    return reply.redirect('/');
  });

  app.get('/logout', async (req, reply) => {
    const sid = req.cookies?.demo_sid;
    const session = sid ? sessions.get(sid) : undefined;
    if (sid) sessions.delete(sid);
    reply.clearCookie('demo_sid', { path: '/' });

    const logoutUrl = new URL(`${PUBLIC_ISSUER_URL}/oauth2/logout`);
    if (session?.idToken) logoutUrl.searchParams.set('id_token_hint', session.idToken);
    logoutUrl.searchParams.set('post_logout_redirect_uri', `${DEMO_ORIGIN}/`);
    return reply.redirect(logoutUrl.toString());
  });

  await app.listen({ port: PORT, host: HOST });
  app.log.info(`NSID Demo Relying Party listening on ${DEMO_ORIGIN}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
