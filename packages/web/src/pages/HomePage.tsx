import {
  ArrowRight,
  Check,
  Code2,
  Copy,
  ExternalLink,
  KeyRound,
  Lock,
  Server,
  ShieldCheck,
  Smartphone,
  Users,
} from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Layout } from '../components/Layout';
import { useApp } from '../context/AppContext';

export function HomePage() {
  const { config } = useApp();
  const [copiedUrl, setCopiedUrl] = useState<string | null>(null);

  const brand = config?.providerName ?? 'NSID';
  const issuer = config?.issuerUrl ?? window.location.origin;

  const copy = (value: string, label: string) => {
    void navigator.clipboard.writeText(value);
    setCopiedUrl(label);
    setTimeout(() => setCopiedUrl(null), 1800);
  };

  const features = [
    {
      icon: ShieldCheck,
      title: 'Full OIDC 1.0 & OAuth 2.1',
      desc: 'Authorization Code + PKCE (S256), PAR, Device Flow, Client Credentials, UserInfo, Introspection, Revocation, and RP-Initiated Logout.',
    },
    {
      icon: KeyRound,
      title: 'Zero-Downtime JWKS Rotation',
      desc: 'RS256 & ES256 asymmetric keys encrypted at rest with AES-256-GCM, grace-period verification, and instant Admin rotation.',
    },
    {
      icon: Lock,
      title: 'Hardened Token Security',
      desc: 'Single-use auth codes with replay-attack grant revocation, Refresh Token Rotation with reuse family revocation, and TOTP 2FA.',
    },
    {
      icon: Code2,
      title: 'Self-Service Developer Console',
      desc: 'Issue client_id & client_secret for your apps or third-party developers with dual-secret rotation and copy-paste integration guides.',
    },
    {
      icon: Server,
      title: 'Stateless HA & Rate Limiting',
      desc: 'Runs zero-config on SQLite locally or scales horizontally behind Nginx with PostgreSQL + Redis Lua sliding-window rate limiting.',
    },
    {
      icon: Smartphone,
      title: '100% Free & Self-Hosted',
      desc: 'Zero external SaaS APIs. Built-in offline SVG QR codes, local Email Outbox viewer + optional SMTP, and full white-label control.',
    },
  ];

  return (
    <Layout>
      <div className="space-y-12">
        {/* Hero */}
        <section className="relative overflow-hidden rounded-3xl border border-slate-200/80 bg-gradient-to-br from-slate-900 via-blue-950 to-slate-900 px-6 py-12 text-white shadow-xl sm:px-12 sm:py-16 dark:border-slate-800">
          <div className="relative z-10 max-w-3xl">
            <div className="inline-flex items-center gap-2 rounded-full border border-blue-400/30 bg-blue-500/15 px-3.5 py-1 text-xs font-semibold text-blue-200">
              <ShieldCheck className="h-3.5 w-3.5" />
              OpenID Connect 1.0 · OAuth 2.1 · Zero External APIs
            </div>
            <h1 className="mt-5 text-3xl font-extrabold tracking-tight sm:text-5xl">
              Own Your Identity Infrastructure with {brand}
            </h1>
            <p className="mt-4 text-base leading-relaxed text-slate-300 sm:text-lg">
              {config?.providerTagline ||
                'Self-hosted Google-grade Sign-In, Consent, Multi-Account Switcher, TOTP 2FA, and Developer Console — ready for your own projects and external developers.'}
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              {config?.authenticated ? (
                <>
                  <Link
                    to="/developer"
                    className="inline-flex items-center gap-2 rounded-xl bg-blue-500 px-5 py-3 text-sm font-semibold text-white shadow-lg shadow-blue-500/25 transition hover:bg-blue-400"
                  >
                    Open Developer Console
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                  <Link
                    to="/account"
                    className="inline-flex items-center gap-2 rounded-xl border border-white/20 bg-white/10 px-5 py-3 text-sm font-semibold text-white backdrop-blur transition hover:bg-white/20"
                  >
                    <Users className="h-4 w-4" />
                    My Account Portal
                  </Link>
                </>
              ) : (
                <>
                  <Link
                    to="/login"
                    className="inline-flex items-center gap-2 rounded-xl bg-blue-500 px-5 py-3 text-sm font-semibold text-white shadow-lg shadow-blue-500/25 transition hover:bg-blue-400"
                  >
                    Sign in to {brand}
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                  {config?.allowRegistration && (
                    <Link
                      to="/signup"
                      className="inline-flex items-center gap-2 rounded-xl border border-white/20 bg-white/10 px-5 py-3 text-sm font-semibold text-white backdrop-blur transition hover:bg-white/20"
                    >
                      Create Free Account
                    </Link>
                  )}
                </>
              )}
              {config?.demoClientOrigin && (
                <a
                  href={config.demoClientOrigin}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-500/15 px-5 py-3 text-sm font-semibold text-emerald-200 transition hover:bg-emerald-500/25"
                >
                  Try Live Demo App
                  <ExternalLink className="h-4 w-4" />
                </a>
              )}
            </div>
          </div>
        </section>

        {/* Live Protocol Endpoints */}
        <section className="card-surface p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Standard OIDC Endpoints
              </h2>
              <p className="text-sm text-slate-500 dark:text-slate-400">
                Drop this Issuer URL into NextAuth, Auth.js, Passport, Authlib, Keycloak, Spring Security, or any OIDC client.
              </p>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              Operational
            </span>
          </div>

          <div className="mt-5 grid gap-3 md:grid-cols-2">
            {[
              { label: 'Issuer URL', url: issuer },
              { label: 'Discovery Document', url: `${issuer}/.well-known/openid-configuration` },
              { label: 'JWKS Public Keys', url: `${issuer}/oauth2/jwks.json` },
              { label: 'Authorization Endpoint', url: `${issuer}/oauth2/authorize` },
              { label: 'Token Endpoint', url: `${issuer}/oauth2/token` },
              { label: 'UserInfo Endpoint', url: `${issuer}/oauth2/userinfo` },
            ].map((ep) => (
              <div
                key={ep.label}
                className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    {ep.label}
                  </div>
                  <div className="truncate font-mono text-xs text-slate-800 dark:text-slate-200">
                    {ep.url}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => copy(ep.url, ep.label)}
                  className="shrink-0 rounded-lg border border-slate-200 bg-white p-2 text-slate-600 transition hover:text-blue-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
                  title="Copy URL"
                >
                  {copiedUrl === ep.label ? (
                    <Check className="h-4 w-4 text-emerald-600" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                </button>
              </div>
            ))}
          </div>
        </section>

        {/* Feature Grid */}
        <section className="grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {features.map((f) => {
            const Icon = f.icon;
            return (
              <div key={f.title} className="card-surface p-6 transition hover:border-blue-300 dark:hover:border-blue-700">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-50 text-blue-600 dark:bg-blue-500/15 dark:text-blue-400">
                  <Icon className="h-5 w-5" />
                </div>
                <h3 className="mt-4 text-base font-bold text-slate-900 dark:text-white">
                  {f.title}
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                  {f.desc}
                </p>
              </div>
            );
          })}
        </section>
      </div>
    </Layout>
  );
}
