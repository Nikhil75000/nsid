import {
  Activity,
  AppWindow,
  BadgeCheck,
  KeyRound,
  Mail,
  RefreshCw,
  Server,
  Shield,
  Users,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { Navigate } from 'react-router-dom';
import { Layout } from '../../components/Layout';
import { useApp } from '../../context/AppContext';
import { ApiError, apiRequest, formatDateTime } from '../../lib/api';

type AdminTab = 'overview' | 'jwks' | 'users' | 'clients' | 'audit' | 'outbox';

interface OverviewData {
  providerName: string;
  issuerUrl: string;
  instanceId: string;
  dbDriver: string;
  cacheDriver: string;
  smtpConfigured: boolean;
  uptimeSec: number;
  stats: {
    totalUsers: number;
    totalClients: number;
    activeSessions: number;
    activeRefreshTokens: number;
    activeSigningKeys: number;
  };
}

interface JwkRecord {
  kid: string;
  alg: 'RS256' | 'ES256';
  status: 'active' | 'retiring' | 'revoked';
  createdAt: number;
  retiresAt: number | null;
  expiresAt: number | null;
}

interface AdminUser {
  id: string;
  email: string;
  name: string;
  role: 'user' | 'developer' | 'admin';
  status: 'active' | 'suspended';
  emailVerified: boolean;
  totpEnabled: boolean;
  createdAt: number;
}

interface AdminClient {
  clientId: string;
  name: string;
  clientType: string;
  isTrustedFirstParty: boolean;
  isVerified: boolean;
  status: 'active' | 'suspended';
  createdAt: number;
}

interface AuditLogItem {
  id: string;
  eventType: string;
  severity: 'info' | 'warn' | 'critical';
  actorUserId: string | null;
  clientId: string | null;
  ipAddress: string | null;
  createdAt: number;
}

interface OutboxItem {
  id: string;
  toEmail: string;
  subject: string;
  bodyText: string;
  status: string;
  createdAt: number;
}

export function AdminConsole() {
  const { config, loading } = useApp();
  const [tab, setTab] = useState<AdminTab>('overview');
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [keys, setKeys] = useState<JwkRecord[]>([]);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [clients, setClients] = useState<AdminClient[]>([]);
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [outbox, setOutbox] = useState<OutboxItem[]>([]);
  const [rotateAlg, setRotateAlg] = useState<'RS256' | 'ES256'>('RS256');
  const [notice, setNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadTab = async (t: AdminTab) => {
    if (t === 'overview') {
      setOverview(await apiRequest<OverviewData>('/api/admin/overview'));
    } else if (t === 'jwks') {
      const d = await apiRequest<{ keys: JwkRecord[] }>('/api/admin/jwks');
      setKeys(d.keys);
    } else if (t === 'users') {
      const d = await apiRequest<{ users: AdminUser[] }>('/api/admin/users');
      setUsers(d.users);
    } else if (t === 'clients') {
      const d = await apiRequest<{ clients: AdminClient[] }>('/api/admin/clients');
      setClients(d.clients);
    } else if (t === 'audit') {
      const d = await apiRequest<{ logs: AuditLogItem[] }>('/api/admin/audit-logs');
      setLogs(d.logs);
    } else if (t === 'outbox') {
      const d = await apiRequest<{ emails: OutboxItem[] }>('/api/admin/outbox');
      setOutbox(d.emails);
    }
  };

  useEffect(() => {
    if (config?.user?.role === 'admin') {
      void loadTab(tab);
    }
  }, [tab, config?.user?.role]);

  if (loading) return null;
  if (!config?.authenticated) return <Navigate to="/login" replace />;
  if (config.user?.role !== 'admin') return <Navigate to="/account" replace />;

  const rotateJwks = async () => {
    setNotice(null);
    try {
      const res = await apiRequest<{ key: JwkRecord; keys: JwkRecord[] }>('/api/admin/jwks/rotate', {
        method: 'POST',
        body: { alg: rotateAlg },
      });
      setKeys(res.keys);
      setNotice({
        type: 'ok',
        text: `Rotated active signing key to ${res.key.kid} (${res.key.alg}). Previous key moved to retiring grace period for zero-downtime verification.`,
      });
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof ApiError ? err.message : 'Key rotation failed.' });
    }
  };

  const updateUser = async (userId: string, body: Record<string, unknown>) => {
    try {
      await apiRequest(`/api/admin/users/${userId}`, { method: 'PATCH', body });
      await loadTab('users');
      setNotice({ type: 'ok', text: 'User updated.' });
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof ApiError ? err.message : 'Failed to update user.' });
    }
  };

  const updateClient = async (clientId: string, body: Record<string, unknown>) => {
    await apiRequest(`/api/admin/clients/${encodeURIComponent(clientId)}`, { method: 'PATCH', body });
    await loadTab('clients');
    setNotice({ type: 'ok', text: 'Client governance updated.' });
  };

  const tabs: { id: AdminTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'overview', label: 'Cluster Overview', icon: Server },
    { id: 'jwks', label: 'JWKS Keys', icon: KeyRound },
    { id: 'users', label: 'Users', icon: Users },
    { id: 'clients', label: 'Clients', icon: AppWindow },
    { id: 'audit', label: 'Audit Logs', icon: Activity },
    { id: 'outbox', label: 'Email Outbox', icon: Mail },
  ];

  return (
    <Layout>
      <div className="space-y-6">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full bg-blue-50 px-3 py-1 text-xs font-semibold text-blue-700 dark:bg-blue-500/15 dark:text-blue-300">
            <Shield className="h-3.5 w-3.5" /> Super Admin Control Plane
          </div>
          <h1 className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {config.providerName} Administration
          </h1>
        </div>

        <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2 dark:border-slate-800">
          {tabs.map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => {
                  setTab(t.id);
                  setNotice(null);
                }}
                className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-sm font-medium transition ${
                  tab === t.id
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                }`}
              >
                <Icon className="h-4 w-4" /> {t.label}
              </button>
            );
          })}
        </div>

        {notice && (
          <div
            className={`rounded-xl border px-4 py-3 text-sm font-medium ${
              notice.type === 'ok'
                ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300'
                : 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300'
            }`}
          >
            {notice.text}
          </div>
        )}

        {tab === 'overview' && overview && (
          <div className="space-y-6">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
              {[
                { label: 'Total Users', val: overview.stats.totalUsers },
                { label: 'OAuth Clients', val: overview.stats.totalClients },
                { label: 'Active Sessions', val: overview.stats.activeSessions },
                { label: 'Refresh Tokens', val: overview.stats.activeRefreshTokens },
                { label: 'Active JWKs', val: overview.stats.activeSigningKeys },
              ].map((m) => (
                <div key={m.label} className="card-surface p-5">
                  <div className="text-xs font-semibold uppercase text-slate-500">{m.label}</div>
                  <div className="mt-2 text-3xl font-extrabold text-slate-900 dark:text-white">
                    {m.val}
                  </div>
                </div>
              ))}
            </div>

            <div className="card-surface grid gap-4 p-6 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <div className="text-xs font-semibold uppercase text-slate-500">Node Instance ID</div>
                <div className="mt-1 font-mono text-sm font-bold text-slate-900 dark:text-white">
                  {overview.instanceId}
                </div>
              </div>
              <div>
                <div className="text-xs font-semibold uppercase text-slate-500">Database Adapter</div>
                <div className="mt-1 font-mono text-sm font-bold uppercase text-blue-600 dark:text-blue-400">
                  {overview.dbDriver}
                </div>
              </div>
              <div>
                <div className="text-xs font-semibold uppercase text-slate-500">Cache / Rate Limiter</div>
                <div className="mt-1 font-mono text-sm font-bold uppercase text-emerald-600 dark:text-emerald-400">
                  {overview.cacheDriver}
                </div>
              </div>
              <div>
                <div className="text-xs font-semibold uppercase text-slate-500">Email Transport</div>
                <div className="mt-1 font-mono text-sm font-bold text-slate-900 dark:text-white">
                  {overview.smtpConfigured ? 'SMTP Enabled' : 'Built-in Local Outbox'}
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === 'jwks' && (
          <div className="card-surface p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                  Asymmetric JWKS Signing Keys
                </h2>
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  Private keys are encrypted at rest with AES-256-GCM. Rotating generates a new active key and keeps the old public key in `/oauth2/jwks.json` during the grace period.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <select
                  value={rotateAlg}
                  onChange={(e) => setRotateAlg(e.target.value as 'RS256' | 'ES256')}
                  className="input-base w-28 py-2"
                >
                  <option value="RS256">RS256</option>
                  <option value="ES256">ES256</option>
                </select>
                <button type="button" onClick={rotateJwks} className="btn-primary py-2">
                  <RefreshCw className="h-4 w-4" /> Rotate Key Now
                </button>
              </div>
            </div>

            <div className="mt-5 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 text-xs uppercase text-slate-500 dark:border-slate-800">
                  <tr>
                    <th className="py-2.5 pr-4">Key ID (kid)</th>
                    <th className="py-2.5 pr-4">Algorithm</th>
                    <th className="py-2.5 pr-4">Status</th>
                    <th className="py-2.5 pr-4">Created</th>
                    <th className="py-2.5">Grace Expires</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {keys.map((k) => (
                    <tr key={k.kid}>
                      <td className="py-3 pr-4 font-mono text-xs font-semibold text-slate-900 dark:text-white">
                        {k.kid}
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs">{k.alg}</td>
                      <td className="py-3 pr-4">
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                            k.status === 'active'
                              ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                              : k.status === 'retiring'
                                ? 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300'
                                : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                          }`}
                        >
                          {k.status}
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-xs text-slate-500">{formatDateTime(k.createdAt)}</td>
                      <td className="py-3 text-xs text-slate-500">{formatDateTime(k.expiresAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'users' && (
          <div className="card-surface overflow-x-auto p-6">
            <h2 className="mb-4 text-lg font-bold text-slate-900 dark:text-white">User Directory</h2>
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs uppercase text-slate-500 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 pr-4">User</th>
                  <th className="py-2.5 pr-4">Role</th>
                  <th className="py-2.5 pr-4">Verified / 2FA</th>
                  <th className="py-2.5 pr-4">Status</th>
                  <th className="py-2.5">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-3 pr-4">
                      <div className="font-semibold text-slate-900 dark:text-white">{u.name}</div>
                      <div className="text-xs text-slate-500">{u.email}</div>
                    </td>
                    <td className="py-3 pr-4">
                      <select
                        value={u.role}
                        onChange={(e) => void updateUser(u.id, { role: e.target.value })}
                        className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900"
                      >
                        <option value="user">user</option>
                        <option value="developer">developer</option>
                        <option value="admin">admin</option>
                      </select>
                    </td>
                    <td className="py-3 pr-4 text-xs">
                      <span className={u.emailVerified ? 'text-emerald-600' : 'text-amber-600'}>
                        {u.emailVerified ? 'Verified' : 'Unverified'}
                      </span>
                      {' · '}
                      <span>{u.totpEnabled ? '2FA ON' : '2FA OFF'}</span>
                    </td>
                    <td className="py-3 pr-4">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                          u.status === 'active'
                            ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                            : 'bg-red-100 text-red-700 dark:bg-red-500/20 dark:text-red-300'
                        }`}
                      >
                        {u.status}
                      </span>
                    </td>
                    <td className="py-3">
                      <div className="flex gap-2">
                        {!u.emailVerified && (
                          <button
                            type="button"
                            onClick={() => void updateUser(u.id, { emailVerified: true })}
                            className="btn-secondary py-1 text-xs"
                          >
                            Verify
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            void updateUser(u.id, {
                              status: u.status === 'active' ? 'suspended' : 'active',
                            })
                          }
                          className="btn-secondary py-1 text-xs"
                        >
                          {u.status === 'active' ? 'Suspend' : 'Activate'}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'clients' && (
          <div className="card-surface overflow-x-auto p-6">
            <h2 className="mb-4 text-lg font-bold text-slate-900 dark:text-white">
              Registered OAuth Clients Governance
            </h2>
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs uppercase text-slate-500 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 pr-4">Client</th>
                  <th className="py-2.5 pr-4">Type</th>
                  <th className="py-2.5 pr-4">Badges &amp; Trust</th>
                  <th className="py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {clients.map((c) => (
                  <tr key={c.clientId}>
                    <td className="py-3 pr-4">
                      <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-white">
                        {c.name}
                        {c.isVerified && <BadgeCheck className="h-4 w-4 text-blue-600" />}
                      </div>
                      <div className="font-mono text-xs text-slate-500">{c.clientId}</div>
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs uppercase">{c.clientType}</td>
                    <td className="py-3 pr-4">
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => void updateClient(c.clientId, { isVerified: !c.isVerified })}
                          className={`rounded-lg border px-2.5 py-1 text-xs font-medium ${
                            c.isVerified
                              ? 'border-blue-500 bg-blue-50 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300'
                              : 'border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-400'
                          }`}
                        >
                          {c.isVerified ? '✓ Verified App' : 'Mark Verified'}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void updateClient(c.clientId, {
                              isTrustedFirstParty: !c.isTrustedFirstParty,
                            })
                          }
                          className={`rounded-lg border px-2.5 py-1 text-xs font-medium ${
                            c.isTrustedFirstParty
                              ? 'border-emerald-500 bg-emerald-50 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                              : 'border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-400'
                          }`}
                        >
                          {c.isTrustedFirstParty ? '✓ First-Party (Skip Consent)' : 'Require Consent'}
                        </button>
                      </div>
                    </td>
                    <td className="py-3">
                      <button
                        type="button"
                        onClick={() =>
                          void updateClient(c.clientId, {
                            status: c.status === 'active' ? 'suspended' : 'active',
                          })
                        }
                        className="btn-secondary py-1 text-xs"
                      >
                        {c.status === 'active' ? 'Active (Suspend)' : 'Suspended (Enable)'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'audit' && (
          <div className="card-surface p-6">
            <h2 className="mb-4 text-lg font-bold text-slate-900 dark:text-white">System Security Audit Log</h2>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {logs.map((l) => (
                <div key={l.id} className="flex flex-wrap items-center justify-between gap-2 py-3 text-xs">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`rounded-md px-2 py-0.5 font-bold uppercase ${
                        l.severity === 'critical'
                          ? 'bg-red-100 text-red-700 dark:bg-red-500/20 dark:text-red-300'
                          : l.severity === 'warn'
                            ? 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300'
                            : 'bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                      }`}
                    >
                      {l.severity}
                    </span>
                    <span className="font-mono font-semibold text-slate-900 dark:text-white">
                      {l.eventType}
                    </span>
                    {l.clientId && (
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                        {l.clientId}
                      </span>
                    )}
                  </div>
                  <div className="text-slate-500">
                    {l.ipAddress && <span className="mr-3 font-mono">{l.ipAddress}</span>}
                    {formatDateTime(l.createdAt)}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'outbox' && (
          <div className="card-surface p-6">
            <h2 className="text-lg font-bold text-slate-900 dark:text-white">
              Built-In Local Email Outbox (Zero External APIs)
            </h2>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              All email verification and password reset links are captured here automatically when no SMTP server is configured.
            </p>
            <div className="mt-5 space-y-4">
              {outbox.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500 dark:border-slate-700">
                  No emails generated yet.
                </div>
              ) : (
                outbox.map((m) => (
                  <div key={m.id} className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-semibold text-slate-900 dark:text-white">{m.subject}</span>
                        <span className="ml-2 text-xs text-slate-500">→ {m.toEmail}</span>
                      </div>
                      <span className="text-xs text-slate-400">
                        [{m.status}] {formatDateTime(m.createdAt)}
                      </span>
                    </div>
                    <pre className="mt-3 whitespace-pre-wrap rounded-lg bg-slate-50 p-3 font-mono text-xs text-slate-700 dark:bg-slate-950 dark:text-slate-300">
                      {m.bodyText}
                    </pre>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>
    </Layout>
  );
}
