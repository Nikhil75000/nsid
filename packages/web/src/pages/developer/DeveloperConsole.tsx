import {
  ArrowLeft,
  BarChart3,
  Check,
  Code2,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Settings,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { Navigate } from 'react-router-dom';
import { Layout } from '../../components/Layout';
import { useApp } from '../../context/AppContext';
import { ApiError, apiRequest, formatDateTime } from '../../lib/api';

interface OAuthClient {
  id: string;
  clientId: string;
  name: string;
  description: string;
  clientType: 'web' | 'spa' | 'native' | 'm2m' | 'device';
  isPublic: boolean;
  homepageUrl: string | null;
  privacyUrl: string | null;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  grantTypes: string[];
  allowedScopes: string[];
  subjectType: 'public' | 'pairwise';
  requirePkce: boolean;
  isTrustedFirstParty: boolean;
  isVerified: boolean;
  status: 'active' | 'suspended';
  accessTokenTtl: number;
  idTokenTtl: number;
  refreshTokenTtl: number;
  createdAt: number;
}

interface ClientSecretMeta {
  id: string;
  label: string;
  secretPrefix: string;
  status: 'active' | 'revoked';
  lastUsedAt: number | null;
  createdAt: number;
}

interface ClientDetailPayload {
  client: OAuthClient;
  secrets: ClientSecretMeta[];
  analytics: {
    connectedUsers: number;
    activeRefreshTokens: number;
    tokensIssued7d: number;
  };
  recentEvents: {
    id: string;
    eventType: string;
    severity: string;
    ipAddress: string | null;
    createdAt: number;
  }[];
}

export function DeveloperConsole() {
  const { config, loading } = useApp();
  const [clients, setClients] = useState<OAuthClient[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ClientDetailPayload | null>(null);
  const [detailTab, setDetailTab] = useState<'credentials' | 'settings' | 'quickstart' | 'analytics'>('credentials');
  const [showCreate, setShowCreate] = useState(false);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Create form state
  const [cName, setCName] = useState('');
  const [cDesc, setCDesc] = useState('');
  const [cType, setCType] = useState<OAuthClient['clientType']>('web');
  const [cRedirects, setCRedirects] = useState('http://localhost:3000/api/auth/callback/nsid');
  const [cPostLogouts, setCPostLogouts] = useState('http://localhost:3000');
  const [cScopes, setCScopes] = useState('openid profile email offline_access');
  const [cSubjectType, setCSubjectType] = useState<'public' | 'pairwise'>('public');

  // Edit settings state
  const [eName, setEName] = useState('');
  const [eDesc, setEDesc] = useState('');
  const [eHomepage, setEHomepage] = useState('');
  const [eRedirects, setERedirects] = useState('');
  const [ePostLogouts, setEPostLogouts] = useState('');
  const [eScopes, setEScopes] = useState('');
  const [eAccessTtl, setEAccessTtl] = useState(3600);
  const [eRefreshTtl, setERefreshTtl] = useState(2592000);
  const [eRequirePkce, setERequirePkce] = useState(true);

  const [snippetTab, setSnippetTab] = useState<'nextauth' | 'node' | 'python' | 'curl'>('nextauth');

  const loadClients = async () => {
    const res = await apiRequest<{ clients: OAuthClient[] }>('/api/developer/clients');
    setClients(res.clients);
  };

  const loadDetail = async (clientId: string) => {
    const res = await apiRequest<ClientDetailPayload>(`/api/developer/clients/${encodeURIComponent(clientId)}`);
    setDetail(res);
    setEName(res.client.name);
    setEDesc(res.client.description);
    setEHomepage(res.client.homepageUrl ?? '');
    setERedirects(res.client.redirectUris.join('\n'));
    setEPostLogouts(res.client.postLogoutRedirectUris.join('\n'));
    setEScopes(res.client.allowedScopes.join(' '));
    setEAccessTtl(res.client.accessTokenTtl);
    setERefreshTtl(res.client.refreshTokenTtl);
    setERequirePkce(res.client.requirePkce);
  };

  useEffect(() => {
    if (config?.authenticated) {
      void loadClients();
    }
  }, [config?.authenticated]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    }
  }, [selectedId]);

  if (loading) return null;
  if (!config?.authenticated || !config.user) return <Navigate to="/login" replace />;

  const issuer = config.issuerUrl;
  const copy = (text: string, key: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const redirectUris = cRedirects
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const postLogoutRedirectUris = cPostLogouts
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedScopes = cScopes
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const res = await apiRequest<{ client: OAuthClient; clientSecret: string | null }>(
        '/api/developer/clients',
        {
          method: 'POST',
          body: {
            name: cName,
            description: cDesc,
            clientType: cType,
            redirectUris: cType === 'm2m' || cType === 'device' ? [] : redirectUris,
            postLogoutRedirectUris,
            allowedScopes,
            subjectType: cSubjectType,
          },
        }
      );

      setShowCreate(false);
      setCName('');
      setCDesc('');
      await loadClients();
      setSelectedId(res.client.clientId);
      setDetailTab('credentials');
      if (res.clientSecret) {
        setRevealedSecret(res.clientSecret);
      }
      setNotice({ type: 'ok', text: `OAuth Client "${res.client.name}" created!` });
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof ApiError ? err.message : 'Failed to create client.' });
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    setNotice(null);
    try {
      await apiRequest(`/api/developer/clients/${encodeURIComponent(detail.client.clientId)}`, {
        method: 'PATCH',
        body: {
          name: eName,
          description: eDesc,
          homepageUrl: eHomepage || null,
          redirectUris: eRedirects.split('\n').map((s) => s.trim()).filter(Boolean),
          postLogoutRedirectUris: ePostLogouts.split('\n').map((s) => s.trim()).filter(Boolean),
          allowedScopes: eScopes.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
          accessTokenTtl: Number(eAccessTtl),
          refreshTokenTtl: Number(eRefreshTtl),
          requirePkce: eRequirePkce,
        },
      });
      await loadDetail(detail.client.clientId);
      await loadClients();
      setNotice({ type: 'ok', text: 'Client settings saved.' });
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof ApiError ? err.message : 'Failed to update client.' });
    }
  };

  const handleCreateSecret = async () => {
    if (!detail) return;
    setNotice(null);
    try {
      const res = await apiRequest<{ clientSecret: string }>(
        `/api/developer/clients/${encodeURIComponent(detail.client.clientId)}/secrets`,
        { method: 'POST', body: { label: `Rotated ${new Date().toLocaleDateString()}` } }
      );
      setRevealedSecret(res.clientSecret);
      await loadDetail(detail.client.clientId);
      setNotice({
        type: 'ok',
        text: 'New active secret generated! Deploy it to your app, then revoke the old secret for zero-downtime rotation.',
      });
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof ApiError ? err.message : 'Failed to create secret.' });
    }
  };

  const handleRevokeSecret = async (secretId: string) => {
    if (!detail) return;
    await apiRequest(
      `/api/developer/clients/${encodeURIComponent(detail.client.clientId)}/secrets/${secretId}`,
      { method: 'DELETE' }
    );
    await loadDetail(detail.client.clientId);
    setNotice({ type: 'ok', text: 'Client secret revoked immediately.' });
  };

  const handleDeleteClient = async () => {
    if (!detail || !window.confirm(`Permanently delete client "${detail.client.name}"?`)) return;
    await apiRequest(`/api/developer/clients/${encodeURIComponent(detail.client.clientId)}`, {
      method: 'DELETE',
    });
    setSelectedId(null);
    setDetail(null);
    await loadClients();
    setNotice({ type: 'ok', text: 'Client deleted.' });
  };

  const renderSnippet = (client: OAuthClient) => {
    const redirect = client.redirectUris[0] ?? 'http://localhost:3000/callback';
    if (snippetTab === 'nextauth') {
      return `// NextAuth.js / Auth.js Custom OIDC Provider
{
  id: "nsid",
  name: "${config.providerName}",
  type: "oidc",
  issuer: "${issuer}",
  clientId: "${client.clientId}",
  ${client.isPublic ? '// Public client (PKCE enabled automatically)' : 'clientSecret: process.env.NSID_CLIENT_SECRET,'}
  authorization: { params: { scope: "${client.allowedScopes.join(' ')}" } },
}`;
    }
    if (snippetTab === 'node') {
      return `// Node.js (openid-client v6)
import * as client from "openid-client";

const config = await client.discovery(
  new URL("${issuer}"),
  "${client.clientId}",
  ${client.isPublic ? 'undefined' : 'process.env.NSID_CLIENT_SECRET'}
);

const codeVerifier = client.randomPKCECodeVerifier();
const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
const authUrl = client.buildAuthorizationUrl(config, {
  redirect_uri: "${redirect}",
  scope: "${client.allowedScopes.join(' ')}",
  code_challenge: codeChallenge,
  code_challenge_method: "S256",
});`;
    }
    if (snippetTab === 'python') {
      return `# Python (Authlib / FastAPI / Flask)
from authlib.integrations.starlette_client import OAuth

oauth = OAuth()
oauth.register(
    name="nsid",
    server_metadata_url="${issuer}/.well-known/openid-configuration",
    client_id="${client.clientId}",
    ${client.isPublic ? '# Public client' : 'client_secret=os.environ["NSID_CLIENT_SECRET"],'}
    client_kwargs={"scope": "${client.allowedScopes.join(' ')}", "code_challenge_method": "S256"},
)`;
    }
    return client.clientType === 'm2m'
      ? `# Machine-to-Machine (Client Credentials)
curl -X POST ${issuer}/oauth2/token \\
  -u "${client.clientId}:YOUR_CLIENT_SECRET" \\
  -d "grant_type=client_credentials" \\
  -d "scope=${client.allowedScopes.join(' ')}"`
      : `# Discovery & Token Exchange (cURL)
curl ${issuer}/.well-known/openid-configuration

curl -X POST ${issuer}/oauth2/token \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "grant_type=authorization_code" \\
  -d "client_id=${client.clientId}" \\
  ${client.isPublic ? '' : '-d "client_secret=YOUR_CLIENT_SECRET" \\\n  '}-d "code=AUTH_CODE" \\
  -d "redirect_uri=${redirect}" \\
  -d "code_verifier=PKCE_CODE_VERIFIER"`;
  };

  return (
    <Layout>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Developer Console
            </h1>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Create and manage OAuth 2.0 / OpenID Connect client applications powered by {config.providerName}.
            </p>
          </div>
          {!selectedId && (
            <button
              type="button"
              onClick={() => {
                setShowCreate(true);
                setNotice(null);
              }}
              className="btn-primary"
            >
              <Plus className="h-4 w-4" /> Register OAuth Client
            </button>
          )}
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

        {revealedSecret && (
          <div className="rounded-2xl border-2 border-amber-400 bg-amber-50 p-5 dark:border-amber-600 dark:bg-amber-950/40">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-bold text-amber-950 dark:text-amber-200">
                Copy your Client Secret now — it will never be displayed again!
              </div>
              <button
                type="button"
                onClick={() => setRevealedSecret(null)}
                className="text-xs font-semibold text-amber-800 underline dark:text-amber-300"
              >
                Dismiss
              </button>
            </div>
            <div className="mt-3 flex items-center gap-2">
              <code className="flex-1 overflow-x-auto rounded-xl bg-white px-4 py-2.5 font-mono text-sm font-bold text-slate-900 shadow-xs dark:bg-slate-900 dark:text-white">
                {revealedSecret}
              </code>
              <button
                type="button"
                onClick={() => copy(revealedSecret, 'new-secret')}
                className="btn-primary"
              >
                {copiedKey === 'new-secret' ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                {copiedKey === 'new-secret' ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>
        )}

        {/* Create Client Form Modal/Card */}
        {showCreate && (
          <div className="card-surface p-6">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                New OAuth 2.0 / OIDC Client
              </h2>
              <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary py-1.5 text-xs">
                Cancel
              </button>
            </div>
            <form onSubmit={handleCreate} className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                  Application Name
                </label>
                <input
                  type="text"
                  required
                  value={cName}
                  onChange={(e) => setCName(e.target.value)}
                  placeholder="My SaaS Dashboard"
                  className="input-base"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                  Application Type
                </label>
                <select
                  value={cType}
                  onChange={(e) => setCType(e.target.value as OAuthClient['clientType'])}
                  className="input-base"
                >
                  <option value="web">Web Application (Confidential + Secret + PKCE)</option>
                  <option value="spa">Single-Page App / React / Vue (Public + PKCE)</option>
                  <option value="native">Native Mobile / Desktop (Public + PKCE)</option>
                  <option value="m2m">Machine-to-Machine Service (Client Credentials)</option>
                  <option value="device">CLI / TV / IoT Device (Device Code Flow)</option>
                </select>
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                  Description
                </label>
                <input
                  type="text"
                  value={cDesc}
                  onChange={(e) => setCDesc(e.target.value)}
                  placeholder="Shown to users on the OAuth Consent screen"
                  className="input-base"
                />
              </div>
              {cType !== 'm2m' && cType !== 'device' && (
                <>
                  <div>
                    <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                      Allowed Redirect URIs <span className="text-xs text-slate-400">(one per line)</span>
                    </label>
                    <textarea
                      rows={3}
                      required
                      value={cRedirects}
                      onChange={(e) => setCRedirects(e.target.value)}
                      className="input-base font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                      Post-Logout Redirect URIs <span className="text-xs text-slate-400">(one per line)</span>
                    </label>
                    <textarea
                      rows={3}
                      value={cPostLogouts}
                      onChange={(e) => setCPostLogouts(e.target.value)}
                      className="input-base font-mono text-xs"
                    />
                  </div>
                </>
              )}
              <div>
                <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                  Allowed Scopes <span className="text-xs text-slate-400">(space separated)</span>
                </label>
                <input
                  type="text"
                  value={cScopes}
                  onChange={(e) => setCScopes(e.target.value)}
                  className="input-base font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                  Subject Identifier Type
                </label>
                <select
                  value={cSubjectType}
                  onChange={(e) => setCSubjectType(e.target.value as 'public' | 'pairwise')}
                  className="input-base"
                >
                  <option value="public">Public (Same sub UUID across apps)</option>
                  <option value="pairwise">Pairwise (Privacy-preserving per-domain sub)</option>
                </select>
              </div>
              <div className="sm:col-span-2">
                <button type="submit" className="btn-primary">
                  Create Client &amp; Issue Credentials
                </button>
              </div>
            </form>
          </div>
        )}

        {/* Client List vs Client Detail */}
        {!selectedId ? (
          clients.length === 0 ? (
            <div className="card-surface p-12 text-center">
              <Code2 className="mx-auto h-10 w-10 text-slate-400" />
              <h3 className="mt-3 text-base font-bold text-slate-900 dark:text-white">
                No OAuth Clients Yet
              </h3>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Register your first application to receive a Client ID and start authenticating users via OIDC.
              </p>
              <button type="button" onClick={() => setShowCreate(true)} className="btn-primary mt-5">
                <Plus className="h-4 w-4" /> Register OAuth Client
              </button>
            </div>
          ) : (
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
              {clients.map((c) => (
                <button
                  key={c.clientId}
                  type="button"
                  onClick={() => {
                    setSelectedId(c.clientId);
                    setDetailTab('credentials');
                    setRevealedSecret(null);
                  }}
                  className="card-surface flex flex-col justify-between p-5 text-left transition hover:border-blue-400 hover:shadow-md dark:hover:border-blue-600"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-slate-900 dark:text-white">{c.name}</span>
                      <span className="rounded-md bg-blue-50 px-2 py-0.5 font-mono text-[11px] font-semibold uppercase text-blue-700 dark:bg-blue-500/15 dark:text-blue-300">
                        {c.clientType}
                      </span>
                    </div>
                    <p className="mt-1.5 line-clamp-2 text-xs text-slate-500 dark:text-slate-400">
                      {c.description || 'No description'}
                    </p>
                  </div>
                  <div className="mt-4 border-t border-slate-100 pt-3 dark:border-slate-800">
                    <div className="truncate font-mono text-xs text-slate-600 dark:text-slate-300">
                      {c.clientId}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-400">
                      <span>{c.isPublic ? 'Public (PKCE)' : 'Confidential'}</span>
                      <span className={c.status === 'active' ? 'text-emerald-600' : 'text-red-500'}>
                        ● {c.status}
                      </span>
                    </div>
                  </div>
                </button>
              ))}
            </div>
          )
        ) : (
          detail && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedId(null);
                    setDetail(null);
                    setRevealedSecret(null);
                  }}
                  className="btn-secondary py-2 text-xs"
                >
                  <ArrowLeft className="h-4 w-4" /> All Clients
                </button>
                <div className="flex items-center gap-2">
                  <span className="text-lg font-bold text-slate-900 dark:text-white">
                    {detail.client.name}
                  </span>
                  <span className="rounded-md bg-blue-50 px-2.5 py-0.5 font-mono text-xs font-semibold uppercase text-blue-700 dark:bg-blue-500/15 dark:text-blue-300">
                    {detail.client.clientType}
                  </span>
                </div>
              </div>

              {/* Detail Tabs */}
              <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2 dark:border-slate-800">
                {[
                  { id: 'credentials', label: 'Credentials & Secrets', icon: KeyRound },
                  { id: 'settings', label: 'OAuth Settings', icon: Settings },
                  { id: 'quickstart', label: 'Integration Code', icon: Code2 },
                  { id: 'analytics', label: 'Analytics & Logs', icon: BarChart3 },
                ].map((t) => {
                  const Icon = t.icon;
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setDetailTab(t.id as typeof detailTab)}
                      className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-sm font-medium transition ${
                        detailTab === t.id
                          ? 'bg-blue-600 text-white'
                          : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                      }`}
                    >
                      <Icon className="h-4 w-4" /> {t.label}
                    </button>
                  );
                })}
              </div>

              {detailTab === 'credentials' && (
                <div className="space-y-5">
                  <div className="card-surface p-6">
                    <h3 className="text-sm font-bold uppercase tracking-wider text-slate-500">
                      Client Identifiers
                    </h3>
                    <div className="mt-4 grid gap-4 md:grid-cols-2">
                      <div>
                        <div className="text-xs font-medium text-slate-500">Client ID</div>
                        <div className="mt-1 flex items-center gap-2">
                          <code className="flex-1 truncate rounded-xl bg-slate-100 px-3.5 py-2.5 font-mono text-xs font-semibold text-slate-900 dark:bg-slate-950 dark:text-slate-100">
                            {detail.client.clientId}
                          </code>
                          <button
                            type="button"
                            onClick={() => copy(detail.client.clientId, 'cid')}
                            className="btn-secondary py-2"
                          >
                            {copiedKey === 'cid' ? <Check className="h-4 w-4 text-emerald-600" /> : <Copy className="h-4 w-4" />}
                          </button>
                        </div>
                      </div>
                      <div>
                        <div className="text-xs font-medium text-slate-500">OIDC Issuer URL</div>
                        <div className="mt-1 flex items-center gap-2">
                          <code className="flex-1 truncate rounded-xl bg-slate-100 px-3.5 py-2.5 font-mono text-xs font-semibold text-slate-900 dark:bg-slate-950 dark:text-slate-100">
                            {issuer}
                          </code>
                          <button
                            type="button"
                            onClick={() => copy(issuer, 'iss')}
                            className="btn-secondary py-2"
                          >
                            {copiedKey === 'iss' ? <Check className="h-4 w-4 text-emerald-600" /> : <Copy className="h-4 w-4" />}
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>

                  {!detail.client.isPublic ? (
                    <div className="card-surface p-6">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <h3 className="text-base font-bold text-slate-900 dark:text-white">
                            Client Secrets (Zero-Downtime Dual Rotation)
                          </h3>
                          <p className="text-xs text-slate-500 dark:text-slate-400">
                            Up to 3 active secrets may coexist so you can roll out a new secret before revoking the old one.
                          </p>
                        </div>
                        <button type="button" onClick={handleCreateSecret} className="btn-primary py-2 text-xs">
                          <RefreshCw className="h-3.5 w-3.5" /> Generate New Secret
                        </button>
                      </div>

                      <div className="mt-4 divide-y divide-slate-200 dark:divide-slate-800">
                        {detail.secrets.map((s) => (
                          <div key={s.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                            <div>
                              <div className="flex items-center gap-2">
                                <span className="text-sm font-semibold text-slate-900 dark:text-white">
                                  {s.label}
                                </span>
                                <code className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                                  {s.secretPrefix}••••••••••••
                                </code>
                                <span
                                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                                    s.status === 'active'
                                      ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                                      : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                                  }`}
                                >
                                  {s.status}
                                </span>
                              </div>
                              <div className="mt-1 text-xs text-slate-400">
                                Created: {formatDateTime(s.createdAt)} · Last used: {formatDateTime(s.lastUsedAt)}
                              </div>
                            </div>
                            {s.status === 'active' && (
                              <button
                                type="button"
                                onClick={() => handleRevokeSecret(s.id)}
                                className="btn-secondary py-1.5 text-xs text-red-600 dark:text-red-400"
                              >
                                <Trash2 className="h-3.5 w-3.5" /> Revoke
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="card-surface flex items-center gap-3 p-5 text-sm text-slate-600 dark:text-slate-300">
                      <ShieldCheck className="h-5 w-5 text-blue-600" />
                      This is a <strong>Public Client</strong> ({detail.client.clientType}). It authenticates securely using mandatory <strong>PKCE (S256)</strong> without a client secret.
                    </div>
                  )}
                </div>
              )}

              {detailTab === 'settings' && (
                <div className="card-surface p-6">
                  <form onSubmit={handleSaveSettings} className="grid gap-4 sm:grid-cols-2">
                    <div>
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Application Name
                      </label>
                      <input type="text" required value={eName} onChange={(e) => setEName(e.target.value)} className="input-base" />
                    </div>
                    <div>
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Homepage URL
                      </label>
                      <input type="url" value={eHomepage} onChange={(e) => setEHomepage(e.target.value)} className="input-base" />
                    </div>
                    <div className="sm:col-span-2">
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Description
                      </label>
                      <input type="text" value={eDesc} onChange={(e) => setEDesc(e.target.value)} className="input-base" />
                    </div>
                    <div>
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Allowed Redirect URIs (one per line)
                      </label>
                      <textarea rows={4} value={eRedirects} onChange={(e) => setERedirects(e.target.value)} className="input-base font-mono text-xs" />
                    </div>
                    <div>
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Post-Logout Redirect URIs (one per line)
                      </label>
                      <textarea rows={4} value={ePostLogouts} onChange={(e) => setEPostLogouts(e.target.value)} className="input-base font-mono text-xs" />
                    </div>
                    <div className="sm:col-span-2">
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Allowed Scopes (space separated)
                      </label>
                      <input type="text" value={eScopes} onChange={(e) => setEScopes(e.target.value)} className="input-base font-mono text-xs" />
                    </div>
                    <div>
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Access Token TTL (seconds)
                      </label>
                      <input type="number" min={60} max={86400} value={eAccessTtl} onChange={(e) => setEAccessTtl(Number(e.target.value))} className="input-base" />
                    </div>
                    <div>
                      <label className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Refresh Token TTL (seconds)
                      </label>
                      <input type="number" min={300} max={31536000} value={eRefreshTtl} onChange={(e) => setERefreshTtl(Number(e.target.value))} className="input-base" />
                    </div>
                    {!detail.client.isPublic && (
                      <label className="flex items-center gap-2.5 text-sm text-slate-700 sm:col-span-2 dark:text-slate-300">
                        <input type="checkbox" checked={eRequirePkce} onChange={(e) => setERequirePkce(e.target.checked)} className="h-4 w-4 rounded" />
                        Require PKCE (S256) for Authorization Code Flow (OAuth 2.1 recommended)
                      </label>
                    )}
                    <div className="flex flex-wrap items-center justify-between gap-3 pt-2 sm:col-span-2">
                      <button type="submit" className="btn-primary">
                        Save Settings
                      </button>
                      <button type="button" onClick={handleDeleteClient} className="btn-danger">
                        <Trash2 className="h-4 w-4" /> Delete Client
                      </button>
                    </div>
                  </form>
                </div>
              )}

              {detailTab === 'quickstart' && (
                <div className="card-surface p-6">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex gap-1.5">
                      {(['nextauth', 'node', 'python', 'curl'] as const).map((st) => (
                        <button
                          key={st}
                          type="button"
                          onClick={() => setSnippetTab(st)}
                          className={`rounded-lg px-3 py-1.5 text-xs font-semibold uppercase ${
                            snippetTab === st
                              ? 'bg-blue-600 text-white'
                              : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                          }`}
                        >
                          {st}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => copy(renderSnippet(detail.client), 'snippet')}
                      className="btn-secondary py-1.5 text-xs"
                    >
                      {copiedKey === 'snippet' ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                      Copy Snippet
                    </button>
                  </div>
                  <pre className="mt-4 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100">
                    <code>{renderSnippet(detail.client)}</code>
                  </pre>
                </div>
              )}

              {detailTab === 'analytics' && (
                <div className="space-y-5">
                  <div className="grid gap-4 sm:grid-cols-3">
                    <div className="card-surface p-5">
                      <div className="text-xs font-semibold uppercase text-slate-500">Connected Users</div>
                      <div className="mt-2 text-3xl font-extrabold text-slate-900 dark:text-white">
                        {detail.analytics.connectedUsers}
                      </div>
                    </div>
                    <div className="card-surface p-5">
                      <div className="text-xs font-semibold uppercase text-slate-500">Active Refresh Tokens</div>
                      <div className="mt-2 text-3xl font-extrabold text-slate-900 dark:text-white">
                        {detail.analytics.activeRefreshTokens}
                      </div>
                    </div>
                    <div className="card-surface p-5">
                      <div className="text-xs font-semibold uppercase text-slate-500">Tokens Issued (7d)</div>
                      <div className="mt-2 text-3xl font-extrabold text-slate-900 dark:text-white">
                        {detail.analytics.tokensIssued7d}
                      </div>
                    </div>
                  </div>
                  <div className="card-surface p-6">
                    <h3 className="text-base font-bold text-slate-900 dark:text-white">Recent Client Events</h3>
                    <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
                      {detail.recentEvents.length === 0 ? (
                        <div className="py-6 text-center text-sm text-slate-500">No events recorded yet.</div>
                      ) : (
                        detail.recentEvents.map((ev) => (
                          <div key={ev.id} className="flex items-center justify-between py-2.5 text-xs">
                            <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                              {ev.eventType}
                            </span>
                            <span className="text-slate-500">{formatDateTime(ev.createdAt)}</span>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )
        )}
      </div>
    </Layout>
  );
}
