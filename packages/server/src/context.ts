import type { CacheAdapter } from './cache/adapter.js';
import type { AppConfig } from './config/env.js';
import type { JwksManager } from './crypto/jwks.js';
import type { DbAdapter } from './db/types.js';
import type { MetricsRegistry } from './middleware/metrics.js';
import type { AuditService } from './services/audit.js';
import type { ClientService } from './services/clients.js';
import type { MailerService } from './services/mailer.js';
import type { OidcService } from './services/oidc.js';
import type { SessionService } from './services/session.js';

export interface AppContext {
  config: AppConfig;
  db: DbAdapter;
  cache: CacheAdapter;
  jwks: JwksManager;
  metrics: MetricsRegistry;
  audit: AuditService;
  mailer: MailerService;
  sessions: SessionService;
  clients: ClientService;
  oidc: OidcService;
}
