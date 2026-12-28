import type { AppContext } from '../context.js';
import { generateUuid } from '../crypto/encryption.js';
import { hashSecret } from '../crypto/passwords.js';

export async function bootstrapSystem(ctx: AppContext): Promise<void> {
  // 1. Ensure at least one active JWKS signing key exists
  await ctx.jwks.init();

  // 2. Seed initial Admin user if users table is empty
  const userCount = await ctx.db.queryOne<{ cnt: number }>('SELECT COUNT(*) as cnt FROM users');
  let adminUserId: string | null = null;

  if (!userCount || Number(userCount.cnt) === 0) {
    adminUserId = generateUuid();
    const now = Date.now();
    const passwordHash = await hashSecret(ctx.config.bootstrapAdminPassword);
    const nameParts = ctx.config.bootstrapAdminName.trim().split(/\s+/);

    await ctx.db.execute(
      `INSERT INTO users (
        id, email, username, password_hash, name, given_name, family_name,
        email_verified, phone_verified, role, status, totp_enabled,
        failed_login_attempts, created_at, updated_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7,
        1, 0, 'admin', 'active', 0,
        0, $8, $9
      )`,
      [
        adminUserId,
        ctx.config.bootstrapAdminEmail,
        'admin',
        passwordHash,
        ctx.config.bootstrapAdminName,
        nameParts[0] ?? 'Admin',
        nameParts.slice(1).join(' ') || null,
        now,
        now,
      ]
    );

    await ctx.audit.log({
      eventType: 'system.bootstrap.admin_created',
      actorUserId: adminUserId,
      metadata: { email: ctx.config.bootstrapAdminEmail },
    });
  } else {
    const existingAdmin = await ctx.db.queryOne<{ id: string }>(
      `SELECT id FROM users WHERE role = 'admin' ORDER BY created_at ASC LIMIT 1`
    );
    adminUserId = existingAdmin?.id ?? null;
  }

  // 3. Seed Demo Relying Party client so end-to-end OIDC works out of the box
  if (ctx.config.bootstrapDemoClient && adminUserId) {
    const existingDemo = await ctx.clients.findByClientId('nsid_cli_demo_app');
    if (!existingDemo) {
      const demoOrigin = ctx.config.demoClientOrigin;
      await ctx.clients.createClient({
        ownerUserId: adminUserId,
        name: `${ctx.config.providerName} Demo App`,
        description: `Official sample Relying Party demonstrating Sign in with ${ctx.config.providerName} (Authorization Code + PKCE + JWKS Verification).`,
        clientType: 'web',
        homepageUrl: demoOrigin,
        redirectUris: [`${demoOrigin}/callback`, 'http://127.0.0.1:4100/callback'],
        postLogoutRedirectUris: [demoOrigin, `${demoOrigin}/`, 'http://127.0.0.1:4100/'],
        grantTypes: ['authorization_code', 'refresh_token'],
        allowedScopes: ['openid', 'profile', 'email', 'phone', 'offline_access'],
        requirePkce: true,
        isVerified: true,
        isTrustedFirstParty: false, // Keep false so users see the Google-style Consent Screen in demo!
        fixedClientId: 'nsid_cli_demo_app',
        fixedClientSecret: 'nsid_sec_demo_local_secret_2026',
      });
    }
  }
}
