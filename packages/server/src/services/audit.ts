import { generateUuid } from '../crypto/encryption.js';
import type { DbAdapter } from '../db/types.js';

export type AuditSeverity = 'info' | 'warn' | 'critical';

export interface AuditEntry {
  eventType: string;
  severity?: AuditSeverity;
  actorUserId?: string | null;
  clientId?: string | null;
  ipAddress?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown>;
}

export interface AuditLogRecord {
  id: string;
  event_type: string;
  severity: AuditSeverity;
  actor_user_id: string | null;
  client_id: string | null;
  ip_address: string | null;
  user_agent: string | null;
  metadata_json: string;
  created_at: number;
}

export class AuditService {
  constructor(private readonly db: DbAdapter) {}

  async log(entry: AuditEntry): Promise<void> {
    try {
      await this.db.execute(
        `INSERT INTO audit_logs
         (id, event_type, severity, actor_user_id, client_id, ip_address, user_agent, metadata_json, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          generateUuid(),
          entry.eventType,
          entry.severity ?? 'info',
          entry.actorUserId ?? null,
          entry.clientId ?? null,
          entry.ipAddress ?? null,
          entry.userAgent ? entry.userAgent.slice(0, 300) : null,
          JSON.stringify(entry.metadata ?? {}),
          Date.now(),
        ]
      );
    } catch {
      // Never allow audit logging failures to crash auth flows
    }
  }

  async listForUser(userId: string, limit = 50): Promise<AuditLogRecord[]> {
    return this.db.query<AuditLogRecord>(
      `SELECT * FROM audit_logs WHERE actor_user_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [userId, Math.min(limit, 200)]
    );
  }

  async listForClient(clientId: string, limit = 50): Promise<AuditLogRecord[]> {
    return this.db.query<AuditLogRecord>(
      `SELECT * FROM audit_logs WHERE client_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [clientId, Math.min(limit, 200)]
    );
  }

  async listSystem(filters: {
    eventType?: string;
    severity?: string;
    actorUserId?: string;
    clientId?: string;
    limit?: number;
  }): Promise<AuditLogRecord[]> {
    const clauses: string[] = [];
    const params: unknown[] = [];
    let idx = 1;

    if (filters.eventType) {
      clauses.push(`event_type = $${idx++}`);
      params.push(filters.eventType);
    }
    if (filters.severity) {
      clauses.push(`severity = $${idx++}`);
      params.push(filters.severity);
    }
    if (filters.actorUserId) {
      clauses.push(`actor_user_id = $${idx++}`);
      params.push(filters.actorUserId);
    }
    if (filters.clientId) {
      clauses.push(`client_id = $${idx++}`);
      params.push(filters.clientId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(Math.min(filters.limit ?? 100, 300));
    return this.db.query<AuditLogRecord>(
      `SELECT * FROM audit_logs ${where} ORDER BY created_at DESC LIMIT $${idx}`,
      params
    );
  }
}
