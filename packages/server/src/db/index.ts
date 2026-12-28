import type { AppConfig } from '../config/env.js';
import { PostgresAdapter } from './postgres.js';
import { SqliteAdapter } from './sqlite.js';
import type { DbAdapter } from './types.js';

export type { DbAdapter } from './types.js';
export { runMigrations } from './migrations.js';

export function createDbAdapter(config: AppConfig): DbAdapter {
  if (config.dbDriver === 'postgres') {
    if (!config.databaseUrl) {
      throw new Error('DATABASE_URL is required when DB_DRIVER=postgres');
    }
    return new PostgresAdapter(config.databaseUrl);
  }
  return new SqliteAdapter(config.sqlitePath);
}
