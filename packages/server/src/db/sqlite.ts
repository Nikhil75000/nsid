import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type { DbAdapter } from './types.js';

/**
 * Translates PostgreSQL-style $1, $2 positional placeholders to SQLite ? placeholders
 * while preserving string literals and supporting repeated parameter indexes.
 */
function translateSqlForSqlite(
  sql: string,
  params: unknown[]
): { sql: string; values: SQLInputValue[] } {
  const values: SQLInputValue[] = [];
  let out = '';
  let inSingleQuote = false;

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (ch === "'") {
      out += ch;
      if (inSingleQuote && sql[i + 1] === "'") {
        out += sql[i + 1];
        i++;
      } else {
        inSingleQuote = !inSingleQuote;
      }
      continue;
    }

    if (!inSingleQuote && ch === '$') {
      let j = i + 1;
      while (j < sql.length && sql[j] >= '0' && sql[j] <= '9') {
        j++;
      }
      if (j > i + 1) {
        const idx = Number(sql.slice(i + 1, j)) - 1;
        const val = params[idx];
        values.push((val === undefined ? null : val) as SQLInputValue);
        out += '?';
        i = j - 1;
        continue;
      }
    }
    out += ch;
  }

  return { sql: out, values };
}

export class SqliteAdapter implements DbAdapter {
  public readonly driver = 'sqlite' as const;
  private readonly db: DatabaseSync;
  private txDepth = 0;

  constructor(sqlitePath: string) {
    if (sqlitePath !== ':memory:') {
      const resolved = path.resolve(sqlitePath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      this.db = new DatabaseSync(resolved);
    } else {
      this.db = new DatabaseSync(':memory:');
    }

    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    if (sqlitePath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
  }

  async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
    const { sql: translated, values } = translateSqlForSqlite(sql, params);
    const stmt = this.db.prepare(translated);
    const rows = stmt.all(...values);
    return rows.map((row) => ({ ...(row as Record<string, unknown>) })) as T[];
  }

  async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<T | null> {
    const { sql: translated, values } = translateSqlForSqlite(sql, params);
    const stmt = this.db.prepare(translated);
    const row = stmt.get(...values);
    return row ? ({ ...(row as Record<string, unknown>) } as T) : null;
  }

  async execute(sql: string, params: unknown[] = []): Promise<{ rowCount: number }> {
    const { sql: translated, values } = translateSqlForSqlite(sql, params);
    const stmt = this.db.prepare(translated);
    const result = stmt.run(...values);
    return { rowCount: Number(result.changes ?? 0) };
  }

  async execRaw(sql: string): Promise<void> {
    this.db.exec(sql);
  }

  async transaction<T>(fn: (tx: DbAdapter) => Promise<T>): Promise<T> {
    const isOuter = this.txDepth === 0;
    this.txDepth++;
    if (isOuter) {
      this.db.exec('BEGIN IMMEDIATE');
    } else {
      this.db.exec(`SAVEPOINT sp_${this.txDepth}`);
    }
    try {
      const result = await fn(this);
      if (isOuter) {
        this.db.exec('COMMIT');
      } else {
        this.db.exec(`RELEASE SAVEPOINT sp_${this.txDepth}`);
      }
      return result;
    } catch (err) {
      if (isOuter) {
        this.db.exec('ROLLBACK');
      } else {
        this.db.exec(`ROLLBACK TO SAVEPOINT sp_${this.txDepth}`);
      }
      throw err;
    } finally {
      this.txDepth--;
    }
  }

  async ping(): Promise<boolean> {
    try {
      const row = await this.queryOne<{ ok: number }>('SELECT 1 as ok');
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    this.db.close();
  }
}
