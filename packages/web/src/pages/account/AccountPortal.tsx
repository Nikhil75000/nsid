import {
  Activity,
  AppWindow,
  BadgeCheck,
  CheckCircle2,
  Copy,
  KeyRound,
  Laptop,
  Lock,
  Mail,
  Shield,
  ShieldCheck,
  Trash2,
  User,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { Navigate } from 'react-router-dom';
import { Layout } from '../../components/Layout';
import { useApp } from '../../context/AppContext';
import { ApiError, apiRequest, formatDateTime, getInitials } from '../../lib/api';

type Tab = 'profile' | 'security' | 'sessions' | 'apps' | 'activity';

interface SessionItem {
  id: string;
  ipAddress: string | null;
  userAgent: string | null;
  amr: string[];
  lastActiveAt: number;
  createdAt: number;
  isCurrent: boolean;
}

interface ConnectedApp {
  clientId: string;
  name: string;
  description: string;
  homepageUrl: string | null;
  isVerified: boolean;
  scopes: { scope: string; title: string; description: string }[];
  updatedAt: number;
}

interface ActivityEvent {
  id: string;
  eventType: string;
  severity: 'info' | 'warn' | 'critical';
  clientId: string | null;
  ipAddress: string | null;
  createdAt: number;
}

export function AccountPortal() {
  const { config, loading, refresh } = useApp();
  const [tab, setTab] = useState<Tab>('profile');
  const [notice, setNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Profile state
  const [name, setName] = useState('');
  const [username, setUsername] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [picture, setPicture] = useState('');

  // Password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');

  // 2FA state
  const [totpSetup, setTotpSetup] = useState<{ secret: string; qrSvg: string } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disablePw, setDisablePw] = useState('');

  // Data tabs
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [apps, setApps] = useState<ConnectedApp[]>([]);
  const [events, setEvents] = useState<ActivityEvent[]>([]);

  useEffect(() => {
    if (config?.user) {
      setName(config.user.name);
      setUsername(config.user.username ?? '');
      setPhoneNumber(config.user.phoneNumber ?? '');
      setPicture(config.user.picture ?? '');
    }
  }, [config?.user]);

  useEffect(() => {
    if (!config?.authenticated) return;
    if (tab === 'sessions') {
      apiRequest<{ sessions: SessionItem[] }>('/api/account/sessions').then((d) => setSessions(d.sessions));
    } else if (tab === 'apps') {
      apiRequest<{ apps: ConnectedApp[] }>('/api/account/connected-apps').then((d) => setApps(d.apps));
    } else if (tab === 'activity') {
      apiRequest<{ events: ActivityEvent[] }>('/api/account/activity').then((d) => setEvents(d.events));
    }
  }, [tab, config?.authenticated]);

  if (loading) return null;
  if (!config?.authenticated || !config.user) return <Navigate to="/login" replace />;

  const user = config.user;
  const flash = (type: 'ok' | 'err', text: string) => setNotice({ type, text });

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/account/profile', {
        method: 'PATCH',
        body: { name, username, phoneNumber, picture },
      });
      await refresh();
      flash('ok', 'Profile updated successfully.');
    } catch (err) {
      flash('err', err instanceof ApiError ? err.message : 'Failed to update profile.');
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/account/password', {
        method: 'POST',
        body: { currentPassword, newPassword, revokeOtherSessions: true },
      });
      setCurrentPassword('');
      setNewPassword('');
      flash('ok', 'Password changed and other sessions signed out.');
    } catch (err) {
      flash('err', err instanceof ApiError ? err.message : 'Failed to change password.');
    }
  };

  const start2fa = async () => {
    try {
      const data = await apiRequest<{ secret: string; qrSvg: string }>('/api/account/2fa/setup', {
        method: 'POST',
        body: {},
      });
      setTotpSetup(data);
      setRecoveryCodes(null);
    } catch (err) {
      flash('err', err instanceof ApiError ? err.message : 'Unable to start 2FA setup.');
    }
  };

  const confirm2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const data = await apiRequest<{ recoveryCodes: string[] }>('/api/account/2fa/confirm', {
        method: 'POST',
        body: { code: totpCode },
      });
      setTotpSetup(null);
      setTotpCode('');
      setRecoveryCodes(data.recoveryCodes);
      await refresh();
      flash('ok', '2-Step Verification enabled! Save your recovery codes below.');
    } catch (err) {
      flash('err', err instanceof ApiError ? err.message : 'Invalid 6-digit code.');
    }
  };

  const disable2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/account/2fa/disable', {
        method: 'POST',
        body: { password: disablePw },
      });
      setDisablePw('');
      setRecoveryCodes(null);
      await refresh();
      flash('ok', '2-Step Verification has been disabled.');
    } catch (err) {
      flash('err', err instanceof ApiError ? err.message : 'Unable to disable 2FA.');
    }
  };

  const resendVerification = async () => {
    await apiRequest('/api/account/resend-verification', { method: 'POST', body: {} });
    flash('ok', 'Verification email generated! Check your inbox or the Admin Outbox Viewer.');
  };

  const tabs: { id: Tab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'profile', label: 'Personal Info', icon: User },
    { id: 'security', label: 'Security & 2FA', icon: Lock },
    { id: 'sessions', label: 'Active Sessions', icon: Laptop },
    { id: 'apps', label: 'Connected Apps', icon: AppWindow },
    { id: 'activity', label: 'Security Activity', icon: Activity },
  ];

  return (
    <Layout>
      <div className="grid gap-6 lg:grid-cols-[240px_1fr]">
        {/* Sidebar */}
        <aside className="space-y-4">
          <div className="card-surface p-4 text-center">
            <div className="mx-auto flex h-16 w-16 items-center justify-center rounded-full bg-blue-600 text-xl font-bold text-white shadow-md">
              {getInitials(user.name)}
            </div>
            <div className="mt-3 font-bold text-slate-900 dark:text-white">{user.name}</div>
            <div className="truncate text-xs text-slate-500 dark:text-slate-400">{user.email}</div>
            <div className="mt-2 inline-flex items-center gap-1 rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              <Shield className="h-3 w-3" /> {user.role}
            </div>
          </div>

          <nav className="card-surface flex flex-row gap-1 overflow-x-auto p-2 lg:flex-col">
            {tabs.map((t) => {
              const Icon = t.icon;
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    setTab(t.id);
                    setNotice(null);
                  }}
                  className={`flex shrink-0 items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                    active
                      ? 'bg-blue-600 text-white shadow-xs'
                      : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  {t.label}
                </button>
              );
            })}
          </nav>
        </aside>

        {/* Main Panel */}
        <div className="space-y-6">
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

          {tab === 'profile' && (
            <div className="card-surface p-6">
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">Personal Information</h2>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Claims shared with apps you authorize via OpenID Connect scopes (`profile`, `email`, `phone`).
              </p>

              <div className="mt-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 dark:border-slate-800 dark:bg-slate-950/50">
                <div className="flex items-center gap-2.5">
                  <Mail className="h-4 w-4 text-slate-500" />
                  <span className="text-sm font-medium text-slate-800 dark:text-slate-200">
                    {user.email}
                  </span>
                  {user.emailVerified ? (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300">
                      <CheckCircle2 className="h-3 w-3" /> Verified
                    </span>
                  ) : (
                    <span className="rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-semibold text-amber-800 dark:bg-amber-500/20 dark:text-amber-300">
                      Unverified
                    </span>
                  )}
                </div>
                {!user.emailVerified && (
                  <button type="button" onClick={resendVerification} className="btn-secondary py-1.5 text-xs">
                    Send verification link
                  </button>
                )}
              </div>

              <form onSubmit={saveProfile} className="mt-6 grid gap-4 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Display Name
                  </label>
                  <input
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="input-base"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Username
                  </label>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="preferred_username"
                    className="input-base"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Phone Number
                  </label>
                  <input
                    type="tel"
                    value={phoneNumber}
                    onChange={(e) => setPhoneNumber(e.target.value)}
                    placeholder="+91 98765 43210"
                    className="input-base"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Avatar Image URL
                  </label>
                  <input
                    type="url"
                    value={picture}
                    onChange={(e) => setPicture(e.target.value)}
                    placeholder="https://..."
                    className="input-base"
                  />
                </div>
                <div className="sm:col-span-2">
                  <div className="mb-3 rounded-xl bg-slate-50 px-3.5 py-2.5 text-xs text-slate-500 dark:bg-slate-950/60 dark:text-slate-400">
                    Immutable OIDC Subject ID (<code className="font-mono">sub</code>):{' '}
                    <span className="font-mono text-slate-800 dark:text-slate-200">{user.id}</span>
                  </div>
                  <button type="submit" className="btn-primary">
                    Save Changes
                  </button>
                </div>
              </form>
            </div>
          )}

          {tab === 'security' && (
            <div className="space-y-6">
              {/* 2FA Card */}
              <div className="card-surface p-6">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                      2-Step Verification (TOTP Authenticator)
                    </h2>
                    <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                      100% offline RFC 6238 authenticator compatible with Google Authenticator, Authy, 1Password, and Bitwarden.
                    </p>
                  </div>
                  <span
                    className={`rounded-full px-3 py-1 text-xs font-semibold ${
                      user.totpEnabled
                        ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                        : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                    }`}
                  >
                    {user.totpEnabled ? 'Enabled' : 'Not Enabled'}
                  </span>
                </div>

                {recoveryCodes && (
                  <div className="mt-5 rounded-xl border border-amber-300 bg-amber-50 p-4 dark:border-amber-700/60 dark:bg-amber-950/30">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-amber-900 dark:text-amber-200">
                        Save your 10 single-use Recovery Codes (shown once!)
                      </span>
                      <button
                        type="button"
                        onClick={() => void navigator.clipboard.writeText(recoveryCodes.join('\n'))}
                        className="btn-secondary py-1 text-xs"
                      >
                        <Copy className="h-3.5 w-3.5" /> Copy All
                      </button>
                    </div>
                    <div className="mt-3 grid grid-cols-2 gap-2 font-mono text-xs sm:grid-cols-5">
                      {recoveryCodes.map((c) => (
                        <div
                          key={c}
                          className="rounded-lg bg-white px-2.5 py-1.5 text-center font-semibold text-slate-800 shadow-2xs dark:bg-slate-900 dark:text-slate-200"
                        >
                          {c}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {!user.totpEnabled && !totpSetup && (
                  <button type="button" onClick={start2fa} className="btn-primary mt-5">
                    <ShieldCheck className="h-4 w-4" /> Set up Authenticator App
                  </button>
                )}

                {totpSetup && (
                  <div className="mt-5 grid gap-6 rounded-xl border border-slate-200 bg-slate-50 p-5 sm:grid-cols-[220px_1fr] dark:border-slate-800 dark:bg-slate-950/60">
                    <div
                      className="mx-auto overflow-hidden rounded-xl bg-white p-2 shadow-sm"
                      dangerouslySetInnerHTML={{ __html: totpSetup.qrSvg }}
                    />
                    <div className="space-y-4">
                      <div>
                        <div className="text-sm font-semibold text-slate-900 dark:text-white">
                          1. Scan the QR code with your authenticator app
                        </div>
                        <div className="mt-1.5 text-xs text-slate-500">
                          Or enter this Base32 secret manually:
                        </div>
                        <div className="mt-1 flex items-center gap-2">
                          <code className="rounded-lg bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-slate-900 dark:text-slate-100">
                            {totpSetup.secret}
                          </code>
                          <button
                            type="button"
                            onClick={() => void navigator.clipboard.writeText(totpSetup.secret)}
                            className="btn-secondary py-1.5 text-xs"
                          >
                            Copy
                          </button>
                        </div>
                      </div>
                      <form onSubmit={confirm2fa} className="space-y-3">
                        <div className="text-sm font-semibold text-slate-900 dark:text-white">
                          2. Enter the 6-digit verification code
                        </div>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            required
                            maxLength={6}
                            value={totpCode}
                            onChange={(e) => setTotpCode(e.target.value)}
                            placeholder="000000"
                            className="input-base max-w-[160px] text-center font-mono text-base tracking-widest"
                          />
                          <button type="submit" className="btn-primary">
                            Verify &amp; Activate
                          </button>
                        </div>
                      </form>
                    </div>
                  </div>
                )}

                {user.totpEnabled && (
                  <form onSubmit={disable2fa} className="mt-5 flex flex-wrap items-center gap-3 border-t border-slate-200 pt-5 dark:border-slate-800">
                    <input
                      type="password"
                      required
                      value={disablePw}
                      onChange={(e) => setDisablePw(e.target.value)}
                      placeholder="Confirm password to disable 2FA"
                      className="input-base max-w-xs"
                    />
                    <button type="submit" className="btn-danger">
                      Disable 2FA
                    </button>
                  </form>
                )}
              </div>

              {/* Change Password Card */}
              <div className="card-surface p-6">
                <h2 className="text-lg font-bold text-slate-900 dark:text-white">Change Password</h2>
                <form onSubmit={changePassword} className="mt-4 max-w-md space-y-4">
                  <div>
                    <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                      Current Password
                    </label>
                    <input
                      type="password"
                      required
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      className="input-base"
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                      New Password
                    </label>
                    <input
                      type="password"
                      required
                      minLength={10}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      className="input-base"
                    />
                  </div>
                  <button type="submit" className="btn-primary">
                    <KeyRound className="h-4 w-4" /> Update Password
                  </button>
                </form>
              </div>
            </div>
          )}

          {tab === 'sessions' && (
            <div className="card-surface p-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-bold text-slate-900 dark:text-white">Active Devices &amp; Sessions</h2>
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    Review where your account is currently signed in.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await apiRequest('/api/account/sessions/revoke-others', { method: 'POST', body: {} });
                    const d = await apiRequest<{ sessions: SessionItem[] }>('/api/account/sessions');
                    setSessions(d.sessions);
                    flash('ok', 'All other sessions signed out.');
                  }}
                  className="btn-secondary text-xs"
                >
                  Sign out all other devices
                </button>
              </div>

              <div className="mt-5 divide-y divide-slate-200 dark:divide-slate-800">
                {sessions.map((s) => (
                  <div key={s.id} className="flex flex-wrap items-center justify-between gap-4 py-4">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200">
                          {s.ipAddress || 'Unknown IP'}
                        </span>
                        {s.isCurrent && (
                          <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300">
                            Current Session
                          </span>
                        )}
                        <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          AMR: {s.amr.join(', ')}
                        </span>
                      </div>
                      <div className="mt-1 truncate text-xs text-slate-500 dark:text-slate-400">
                        {s.userAgent || 'Browser'}
                      </div>
                      <div className="mt-1 text-[11px] text-slate-400">
                        Last active: {formatDateTime(s.lastActiveAt)} · Signed in: {formatDateTime(s.createdAt)}
                      </div>
                    </div>
                    {!s.isCurrent && (
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/account/sessions/${s.id}`, { method: 'DELETE' });
                          setSessions((prev) => prev.filter((item) => item.id !== s.id));
                        }}
                        className="btn-secondary py-1.5 text-xs text-red-600 dark:text-red-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" /> Revoke
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'apps' && (
            <div className="card-surface p-6">
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">Connected Third-Party Apps</h2>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Apps you have authorized via Sign in with {config.providerName}. Revoking access immediately invalidates all refresh and access tokens.
              </p>

              {apps.length === 0 ? (
                <div className="mt-6 rounded-xl border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500 dark:border-slate-700">
                  No third-party applications connected yet.
                </div>
              ) : (
                <div className="mt-5 space-y-4">
                  {apps.map((app) => (
                    <div
                      key={app.clientId}
                      className="flex flex-wrap items-start justify-between gap-4 rounded-xl border border-slate-200 p-4 dark:border-slate-800"
                    >
                      <div>
                        <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                          {app.name}
                          {app.isVerified && <BadgeCheck className="h-4 w-4 text-blue-600" />}
                        </div>
                        <div className="mt-1 flex flex-wrap gap-1.5">
                          {app.scopes.map((s) => (
                            <span
                              key={s.scope}
                              className="rounded-md bg-blue-50 px-2 py-0.5 font-mono text-[11px] font-medium text-blue-700 dark:bg-blue-500/15 dark:text-blue-300"
                            >
                              {s.scope}
                            </span>
                          ))}
                        </div>
                        <div className="mt-2 text-xs text-slate-400">
                          Authorized: {formatDateTime(app.updatedAt)}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/account/connected-apps/${encodeURIComponent(app.clientId)}`, {
                            method: 'DELETE',
                          });
                          setApps((prev) => prev.filter((a) => a.clientId !== app.clientId));
                          flash('ok', `Revoked access and all tokens for ${app.name}.`);
                        }}
                        className="btn-secondary py-1.5 text-xs text-red-600 dark:text-red-400"
                      >
                        Revoke Access
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'activity' && (
            <div className="card-surface p-6">
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">Recent Security Activity</h2>
              <div className="mt-4 divide-y divide-slate-200 dark:divide-slate-800">
                {events.map((ev) => (
                  <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm">
                    <div className="flex items-center gap-2.5">
                      <span
                        className={`h-2 w-2 rounded-full ${
                          ev.severity === 'critical'
                            ? 'bg-red-500'
                            : ev.severity === 'warn'
                              ? 'bg-amber-500'
                              : 'bg-blue-500'
                        }`}
                      />
                      <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200">
                        {ev.eventType}
                      </span>
                      {ev.clientId && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {ev.clientId}
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-slate-500">
                      {ev.ipAddress && <span className="mr-3 font-mono">{ev.ipAddress}</span>}
                      {formatDateTime(ev.createdAt)}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}
