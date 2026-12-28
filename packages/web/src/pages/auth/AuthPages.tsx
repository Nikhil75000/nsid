import {
  AlertTriangle,
  BadgeCheck,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  LogOut,
  MonitorSmartphone,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AuthCard } from '../../components/AuthCard';
import { useApp } from '../../context/AppContext';
import { ApiError, apiRequest, getInitials } from '../../lib/api';

interface OAuthTxInfo {
  txId: string;
  scopes: { scope: string; title: string; description: string }[];
  loginHint: string | null;
  client: {
    clientId: string;
    name: string;
    description: string;
    logoUrl: string | null;
    homepageUrl: string | null;
    privacyUrl: string | null;
    tosUrl: string | null;
    isVerified: boolean;
    isTrustedFirstParty: boolean;
  };
  user: { id: string; email: string; name: string; picture: string | null } | null;
}

function ErrorBanner({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
}

function SuccessBanner({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-3 text-sm text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
}

// ============================================================================
// 1. LOGIN PAGE (with OAuth Transaction Context + Inline MFA Step-Up)
// ============================================================================
export function LoginPage() {
  const { config, refresh } = useApp();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  const txId = searchParams.get('tx') ?? undefined;
  const loginHint = searchParams.get('login_hint') ?? '';
  const loggedOut = searchParams.get('logged_out') === '1';

  const [txInfo, setTxInfo] = useState<OAuthTxInfo | null>(null);
  const [identifier, setIdentifier] = useState(loginHint);
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (txId) {
      apiRequest<OAuthTxInfo>(`/api/oauth/tx/${encodeURIComponent(txId)}`)
        .then((data) => {
          setTxInfo(data);
          if (data.loginHint && !identifier) setIdentifier(data.loginHint);
        })
        .catch(() => {});
    }
  }, [txId]);

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{
        mfaRequired?: boolean;
        mfaToken?: string;
        redirectTo?: string;
      }>('/api/auth/login', {
        method: 'POST',
        body: { identifier, password, txId },
      });

      if (res.mfaRequired && res.mfaToken) {
        setMfaToken(res.mfaToken);
        return;
      }

      await refresh();
      if (res.redirectTo?.startsWith('/oauth2/')) {
        window.location.href = res.redirectTo;
      } else {
        navigate(res.redirectTo || '/account');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to sign in.');
    } finally {
      setBusy(false);
    }
  };

  const handleMfaSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaToken) return;
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ redirectTo?: string }>('/api/auth/mfa/verify', {
        method: 'POST',
        body: { mfaToken, code: mfaCode },
      });
      await refresh();
      if (res.redirectTo?.startsWith('/oauth2/')) {
        window.location.href = res.redirectTo;
      } else {
        navigate(res.redirectTo || '/account');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid verification code.');
    } finally {
      setBusy(false);
    }
  };

  const brand = config?.providerName ?? 'NSID';

  if (mfaToken) {
    return (
      <AuthCard
        title="2-Step Verification"
        subtitle="Enter the 6-digit code from your authenticator app or a one-time recovery code."
      >
        <ErrorBanner message={error} />
        <form onSubmit={handleMfaSubmit} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
              Verification Code
            </label>
            <input
              type="text"
              autoFocus
              required
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              placeholder="123456 or XXXX-XXXX"
              className="input-base text-center font-mono text-lg tracking-widest"
            />
          </div>
          <button type="submit" disabled={busy} className="btn-primary w-full">
            <KeyRound className="h-4 w-4" />
            {busy ? 'Verifying...' : 'Verify & Continue'}
          </button>
          <button
            type="button"
            onClick={() => {
              setMfaToken(null);
              setMfaCode('');
              setError(null);
            }}
            className="btn-secondary w-full"
          >
            Back to Sign In
          </button>
        </form>
      </AuthCard>
    );
  }

  return (
    <AuthCard
      title={txInfo ? `Sign in to ${txInfo.client.name}` : `Sign in to ${brand}`}
      subtitle={
        txInfo
          ? `Use your ${brand} account to continue to ${txInfo.client.name}.`
          : `Access your ${brand} Account and Developer Console.`
      }
      footer={
        config?.allowRegistration ? (
          <span>
            New to {brand}?{' '}
            <Link
              to={txId ? `/signup?tx=${encodeURIComponent(txId)}` : '/signup'}
              className="font-semibold text-blue-600 hover:underline dark:text-blue-400"
            >
              Create an account
            </Link>
          </span>
        ) : null
      }
    >
      {txInfo && (
        <div className="mb-5 flex items-center gap-3 rounded-xl border border-blue-200/70 bg-blue-50/70 p-3 dark:border-blue-900/50 dark:bg-blue-950/30">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-blue-600 font-bold text-white">
            {getInitials(txInfo.client.name)}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-white">
              <span className="truncate">{txInfo.client.name}</span>
              {txInfo.client.isVerified && (
                <BadgeCheck className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
              )}
            </div>
            <div className="truncate text-xs text-slate-500 dark:text-slate-400">
              {txInfo.client.homepageUrl || txInfo.client.clientId}
            </div>
          </div>
        </div>
      )}

      {loggedOut && <SuccessBanner message="You have been signed out safely." />}
      <ErrorBanner message={error} />

      <form onSubmit={handlePasswordSubmit} className="space-y-4">
        <div>
          <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
            Email or username
          </label>
          <input
            type="text"
            autoComplete="username"
            autoFocus
            required
            value={identifier}
            onChange={(e) => setIdentifier(e.target.value)}
            placeholder="you@example.com"
            className="input-base"
          />
        </div>

        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
              Password
            </label>
            <Link
              to="/forgot-password"
              className="text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
            >
              Forgot password?
            </Link>
          </div>
          <div className="relative">
            <input
              type={showPw ? 'text' : 'password'}
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter your password"
              className="input-base pr-10"
            />
            <button
              type="button"
              onClick={() => setShowPw((v) => !v)}
              className="absolute top-1/2 right-3 -translate-y-1/2 text-slate-400 hover:text-slate-600"
            >
              {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </div>

        <button type="submit" disabled={busy} className="btn-primary w-full">
          {busy ? 'Signing in...' : 'Sign in'}
        </button>
      </form>

      {(config?.browserAccounts?.length ?? 0) > 0 && (
        <div className="mt-4 border-t border-slate-200 pt-4 text-center dark:border-slate-800">
          <Link
            to={txId ? `/select-account?tx=${encodeURIComponent(txId)}` : '/select-account'}
            className="text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
          >
            Choose from signed-in accounts ({config?.browserAccounts.length})
          </Link>
        </div>
      )}
    </AuthCard>
  );
}

// ============================================================================
// 2. SIGNUP PAGE
// ============================================================================
export function SignupPage() {
  const { config, refresh } = useApp();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const txId = searchParams.get('tx') ?? undefined;

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const brand = config?.providerName ?? 'NSID';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ redirectTo?: string }>('/api/auth/register', {
        method: 'POST',
        body: { name, email, username: username || undefined, password, txId },
      });
      await refresh();
      if (res.redirectTo?.startsWith('/oauth2/')) {
        window.location.href = res.redirectTo;
      } else {
        navigate(res.redirectTo || '/account');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to create account.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthCard
      title={`Create your ${brand} Account`}
      subtitle="One secure identity for all your apps and developer projects."
      footer={
        <span>
          Already have an account?{' '}
          <Link
            to={txId ? `/login?tx=${encodeURIComponent(txId)}` : '/login'}
            className="font-semibold text-blue-600 hover:underline dark:text-blue-400"
          >
            Sign in instead
          </Link>
        </span>
      }
    >
      <ErrorBanner message={error} />
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
            Full Name
          </label>
          <input
            type="text"
            required
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Alex Rivera"
            className="input-base"
          />
        </div>
        <div>
          <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
            Email Address
          </label>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="alex@example.com"
            className="input-base"
          />
        </div>
        <div>
          <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
            Username <span className="text-xs text-slate-400">(optional)</span>
          </label>
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="alex.rivera"
            className="input-base"
          />
        </div>
        <div>
          <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
            Password
          </label>
          <input
            type="password"
            required
            minLength={10}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Min 10 chars (upper, lower, number/symbol)"
            className="input-base"
          />
          <p className="mt-1 text-xs text-slate-500">
            At least 10 characters using 3 of: uppercase, lowercase, digits, symbols.
          </p>
        </div>
        <button type="submit" disabled={busy} className="btn-primary w-full">
          {busy ? 'Creating account...' : `Create ${brand} Account`}
        </button>
      </form>
    </AuthCard>
  );
}

// ============================================================================
// 3. GOOGLE-STYLE MULTI-ACCOUNT CHOOSER
// ============================================================================
export function AccountChooserPage() {
  const { config, refresh } = useApp();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const txId = searchParams.get('tx') ?? undefined;

  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const accounts = config?.browserAccounts ?? [];

  const handleSelect = async (userId: string) => {
    setBusyId(userId);
    setError(null);
    try {
      const res = await apiRequest<{ redirectTo: string }>('/api/auth/switch-account', {
        method: 'POST',
        body: { userId, txId },
      });
      await refresh();
      if (res.redirectTo.startsWith('/oauth2/')) {
        window.location.href = res.redirectTo;
      } else {
        navigate(res.redirectTo);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to switch account.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <AuthCard
      title="Choose an account"
      subtitle={`Select which ${config?.providerName ?? 'NSID'} account you want to continue with.`}
    >
      <ErrorBanner message={error} />

      <div className="divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
        {accounts.map((acc) => (
          <button
            key={acc.sessionId}
            type="button"
            disabled={busyId !== null}
            onClick={() => handleSelect(acc.userId)}
            className="flex w-full items-center gap-3.5 bg-white px-4 py-3.5 text-left transition hover:bg-slate-50 dark:bg-slate-900 dark:hover:bg-slate-800/70"
          >
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-blue-600 text-sm font-bold text-white">
              {getInitials(acc.name)}
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                  {acc.name}
                </span>
                {acc.isCurrent && (
                  <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300">
                    Active
                  </span>
                )}
              </div>
              <div className="truncate text-xs text-slate-500 dark:text-slate-400">{acc.email}</div>
            </div>
            {busyId === acc.userId && (
              <span className="text-xs font-medium text-blue-600">Switching...</span>
            )}
          </button>
        ))}

        <Link
          to={txId ? `/login?tx=${encodeURIComponent(txId)}` : '/login'}
          className="flex w-full items-center gap-3.5 bg-slate-50/70 px-4 py-3.5 text-sm font-medium text-slate-700 transition hover:bg-slate-100 dark:bg-slate-950/40 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-dashed border-slate-300 text-slate-500 dark:border-slate-700">
            <Plus className="h-5 w-5" />
          </div>
          Use another account
        </Link>
      </div>
    </AuthCard>
  );
}

// ============================================================================
// 4. GOOGLE-STYLE OAUTH CONSENT SCREEN
// ============================================================================
export function ConsentPage() {
  const { config } = useApp();
  const [searchParams] = useSearchParams();
  const txId = searchParams.get('tx');

  const [txInfo, setTxInfo] = useState<OAuthTxInfo | null>(null);
  const [remember, setRemember] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!txId) {
      setError('Missing authorization transaction.');
      return;
    }
    apiRequest<OAuthTxInfo>(`/api/oauth/tx/${encodeURIComponent(txId)}`)
      .then(setTxInfo)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Authorization request expired.'));
  }, [txId]);

  const submitDecision = async (decision: 'approve' | 'deny') => {
    if (!txId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ redirectUrl: string }>('/api/oauth/consent', {
        method: 'POST',
        body: { txId, decision, remember },
      });
      window.location.href = res.redirectUrl;
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to complete authorization.');
      setBusy(false);
    }
  };

  const brand = config?.providerName ?? 'NSID';

  return (
    <AuthCard
      title={txInfo ? `${txInfo.client.name} wants to access your ${brand} Account` : 'Authorize Application'}
      subtitle={txInfo?.user ? `Signed in as ${txInfo.user.email}` : undefined}
    >
      <ErrorBanner message={error} />

      {txInfo && (
        <div className="space-y-5">
          {/* App Identity Banner */}
          <div className="flex items-center gap-3.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-blue-600 text-base font-bold text-white">
              {getInitials(txInfo.client.name)}
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-white">
                <span className="truncate">{txInfo.client.name}</span>
                {txInfo.client.isVerified ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-blue-100 px-2 py-0.5 text-[10px] font-semibold text-blue-700 dark:bg-blue-500/20 dark:text-blue-300">
                    <BadgeCheck className="h-3 w-3" /> Verified
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800 dark:bg-amber-500/20 dark:text-amber-300">
                    Unverified
                  </span>
                )}
              </div>
              {txInfo.client.description && (
                <p className="mt-0.5 line-clamp-2 text-xs text-slate-500 dark:text-slate-400">
                  {txInfo.client.description}
                </p>
              )}
            </div>
          </div>

          {/* Requested Scopes */}
          <div>
            <div className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              This will allow {txInfo.client.name} to:
            </div>
            <ul className="space-y-2.5">
              {txInfo.scopes.map((s) => (
                <li
                  key={s.scope}
                  className="flex items-start gap-3 rounded-xl border border-slate-200/80 bg-white px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-900/70"
                >
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
                  <div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-white">
                      {s.title}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">{s.description}</div>
                  </div>
                </li>
              ))}
            </ul>
          </div>

          <label className="flex items-center gap-2.5 text-xs text-slate-600 dark:text-slate-400">
            <input
              type="checkbox"
              checked={remember}
              onChange={(e) => setRemember(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-blue-600"
            />
            Remember my decision for these permissions (you can revoke anytime in Account Portal)
          </label>

          <div className="flex gap-3 pt-1">
            <button
              type="button"
              disabled={busy}
              onClick={() => submitDecision('deny')}
              className="btn-secondary flex-1"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => submitDecision('approve')}
              className="btn-primary flex-1"
            >
              {busy ? 'Authorizing...' : 'Allow'}
            </button>
          </div>
        </div>
      )}
    </AuthCard>
  );
}

// ============================================================================
// 5. DEVICE VERIFICATION (RFC 8628 — /device)
// ============================================================================
export function DeviceVerifyPage() {
  const { config } = useApp();
  const [searchParams] = useSearchParams();
  const [userCode, setUserCode] = useState(searchParams.get('user_code') ?? '');
  const [info, setInfo] = useState<{
    userCode: string;
    scopes: { scope: string; title: string; description: string }[];
    client: { name: string; description: string; isVerified: boolean };
  } | null>(null);
  const [done, setDone] = useState<'approved' | 'denied' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const lookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const data = await apiRequest<typeof info>(
        `/api/oauth/device/${encodeURIComponent(userCode.trim().toUpperCase())}`
      );
      setInfo(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid device code.');
    } finally {
      setBusy(false);
    }
  };

  const decide = async (decision: 'approve' | 'deny') => {
    if (!info) return;
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/api/oauth/device/decision', {
        method: 'POST',
        body: { userCode: info.userCode, decision },
      });
      setDone(decision === 'approve' ? 'approved' : 'denied');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to process device code.');
    } finally {
      setBusy(false);
    }
  };

  if (!config?.authenticated) {
    return (
      <AuthCard title="Device Activation" subtitle="Sign in first to authorize a CLI, TV, or IoT device.">
        <Link to="/login" className="btn-primary w-full">
          Sign in to continue
        </Link>
      </AuthCard>
    );
  }

  return (
    <AuthCard
      title="Connect a Device"
      subtitle="Enter the 8-character code displayed on your CLI or smart device."
    >
      <ErrorBanner message={error} />
      {done ? (
        <div className="space-y-4 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-100 text-emerald-600 dark:bg-emerald-500/20 dark:text-emerald-300">
            <MonitorSmartphone className="h-6 w-6" />
          </div>
          <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
            {done === 'approved'
              ? 'Device approved! You can now return to your terminal or device.'
              : 'Device authorization request was denied.'}
          </p>
          <Link to="/account" className="btn-secondary w-full">
            Go to Account Portal
          </Link>
        </div>
      ) : info ? (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="text-sm font-bold text-slate-900 dark:text-white">{info.client.name}</div>
            <div className="mt-1 font-mono text-xs text-blue-600 dark:text-blue-400">
              Code: {info.userCode}
            </div>
          </div>
          <ul className="space-y-2">
            {info.scopes.map((s) => (
              <li key={s.scope} className="text-xs text-slate-600 dark:text-slate-300">
                • <strong>{s.title}</strong> — {s.description}
              </li>
            ))}
          </ul>
          <div className="flex gap-3">
            <button type="button" disabled={busy} onClick={() => decide('deny')} className="btn-secondary flex-1">
              Deny
            </button>
            <button type="button" disabled={busy} onClick={() => decide('approve')} className="btn-primary flex-1">
              Approve Device
            </button>
          </div>
        </div>
      ) : (
        <form onSubmit={lookup} className="space-y-4">
          <input
            type="text"
            required
            autoFocus
            value={userCode}
            onChange={(e) => setUserCode(e.target.value.toUpperCase())}
            placeholder="WDJB-MJHT"
            className="input-base text-center font-mono text-lg tracking-widest uppercase"
          />
          <button type="submit" disabled={busy} className="btn-primary w-full">
            {busy ? 'Checking...' : 'Continue'}
          </button>
        </form>
      )}
    </AuthCard>
  );
}

// ============================================================================
// 6. RECOVERY, EMAIL VERIFICATION, LOGOUT CONFIRM, OAUTH ERROR
// ============================================================================
export function ForgotPasswordPage() {
  const [email, setEmail] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiRequest<{ message: string }>('/api/auth/forgot-password', {
        method: 'POST',
        body: { email },
      });
      setMessage(res.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthCard
      title="Reset your password"
      subtitle="Enter your email address and we will issue a 15-minute single-use reset link."
      footer={
        <Link to="/login" className="font-semibold text-blue-600 hover:underline dark:text-blue-400">
          Back to Sign In
        </Link>
      }
    >
      <SuccessBanner message={message} />
      <form onSubmit={submit} className="space-y-4">
        <input
          type="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="you@example.com"
          className="input-base"
        />
        <button type="submit" disabled={busy} className="btn-primary w-full">
          {busy ? 'Sending...' : 'Send Reset Link'}
        </button>
      </form>
    </AuthCard>
  );
}

export function ResetPasswordPage() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token') ?? '';
  const [newPassword, setNewPassword] = useState('');
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await apiRequest('/api/auth/reset-password', {
        method: 'POST',
        body: { token, newPassword },
      });
      setDone(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to reset password.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthCard title="Choose a new password" subtitle="All existing sessions will be signed out for security.">
      <ErrorBanner message={error} />
      {done ? (
        <div className="space-y-4">
          <SuccessBanner message="Your password has been updated successfully." />
          <Link to="/login" className="btn-primary w-full">
            Sign in with new password
          </Link>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <input
            type="password"
            required
            minLength={10}
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="New strong password (min 10 chars)"
            className="input-base"
          />
          <button type="submit" disabled={busy || !token} className="btn-primary w-full">
            {busy ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      )}
    </AuthCard>
  );
}

export function VerifyEmailPage() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token') ?? '';
  const [status, setStatus] = useState<'loading' | 'ok' | 'error'>('loading');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!token) {
      setStatus('error');
      setError('Missing verification token.');
      return;
    }
    apiRequest('/api/auth/verify-email', { method: 'POST', body: { token } })
      .then(() => setStatus('ok'))
      .catch((err) => {
        setStatus('error');
        setError(err instanceof ApiError ? err.message : 'Verification failed.');
      });
  }, [token]);

  return (
    <AuthCard title="Email Verification">
      {status === 'loading' && <p className="text-sm text-slate-600">Verifying your email address...</p>}
      {status === 'ok' && (
        <div className="space-y-4">
          <SuccessBanner message="Your email address has been verified!" />
          <Link to="/account" className="btn-primary w-full">
            Continue to Account Portal
          </Link>
        </div>
      )}
      {status === 'error' && (
        <div className="space-y-4">
          <ErrorBanner message={error} />
          <Link to="/login" className="btn-secondary w-full">
            Return to Sign In
          </Link>
        </div>
      )}
    </AuthCard>
  );
}

export function LogoutConfirmPage() {
  const { config, refresh } = useApp();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const postLogout = searchParams.get('post_logout_redirect_uri');
  const state = searchParams.get('state');
  const [busy, setBusy] = useState(false);

  const confirmLogout = async (allAccounts: boolean) => {
    setBusy(true);
    await apiRequest('/api/auth/logout', { method: 'POST', body: { allAccounts } });
    await refresh();
    if (postLogout) {
      const url = new URL(postLogout);
      if (state) url.searchParams.set('state', state);
      window.location.href = url.toString();
    } else {
      navigate('/login?logged_out=1');
    }
  };

  return (
    <AuthCard
      title={`Sign out of ${config?.providerName ?? 'NSID'}?`}
      subtitle="An application requested to end your identity session."
    >
      <div className="space-y-3">
        <button type="button" disabled={busy} onClick={() => confirmLogout(false)} className="btn-primary w-full">
          <LogOut className="h-4 w-4" />
          Sign out of current account
        </button>
        <button type="button" disabled={busy} onClick={() => confirmLogout(true)} className="btn-secondary w-full">
          Sign out of all accounts in this browser
        </button>
        <Link to="/account" className="block pt-2 text-center text-xs font-semibold text-slate-500 hover:underline">
          Stay signed in
        </Link>
      </div>
    </AuthCard>
  );
}

export function OAuthErrorPage() {
  const [searchParams] = useSearchParams();
  const errorCode = searchParams.get('error') ?? 'invalid_request';
  const description = searchParams.get('error_description') ?? 'The authorization request could not be processed.';

  return (
    <AuthCard title="Authorization Error" subtitle="The application sent an invalid OAuth 2.0 / OIDC request.">
      <div className="space-y-4">
        <div className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0" />
          <div>
            <div className="font-mono text-xs font-bold uppercase">{errorCode}</div>
            <p className="mt-1">{description}</p>
          </div>
        </div>
        <Link to="/" className="btn-secondary w-full">
          Return Home
        </Link>
      </div>
    </AuthCard>
  );
}
