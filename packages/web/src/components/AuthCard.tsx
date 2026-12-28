import { Moon, ShieldCheck, Sun } from 'lucide-react';
import React from 'react';
import { Link } from 'react-router-dom';
import { useApp } from '../context/AppContext';

export function AuthCard({
  title,
  subtitle,
  children,
  footer,
}: {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  const { config, darkMode, toggleDarkMode } = useApp();
  const brand = config?.providerName ?? 'NSID';

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-gradient-to-br from-slate-50 via-blue-50/40 to-slate-100 px-4 py-10 dark:from-slate-950 dark:via-slate-900 dark:to-slate-950">
      <div className="mb-6 flex w-full max-w-md items-center justify-between">
        <Link to="/" className="flex items-center gap-2.5">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-600 text-white shadow-md shadow-blue-600/20">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <div className="text-lg font-bold tracking-tight text-slate-900 dark:text-white">
              {brand}
            </div>
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              OpenID Connect Identity
            </div>
          </div>
        </Link>
        <button
          type="button"
          onClick={toggleDarkMode}
          aria-label="Toggle color theme"
          className="rounded-xl border border-slate-200 bg-white p-2 text-slate-600 transition hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>
      </div>

      <div className="card-surface w-full max-w-md p-7 sm:p-8">
        <div className="mb-6">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            {title}
          </h1>
          {subtitle && (
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">{subtitle}</p>
          )}
        </div>
        {children}
      </div>

      {footer && (
        <div className="mt-5 w-full max-w-md text-center text-sm text-slate-600 dark:text-slate-400">
          {footer}
        </div>
      )}

      <div className="mt-8 flex flex-wrap items-center justify-center gap-4 text-xs text-slate-500 dark:text-slate-400">
        <span>Secured by {brand} OIDC 1.0</span>
        <span>·</span>
        <a
          href="/.well-known/openid-configuration"
          target="_blank"
          rel="noreferrer"
          className="hover:text-blue-600 dark:hover:text-blue-400"
        >
          Discovery
        </a>
        <span>·</span>
        <a
          href="/oauth2/jwks.json"
          target="_blank"
          rel="noreferrer"
          className="hover:text-blue-600 dark:hover:text-blue-400"
        >
          JWKS
        </a>
      </div>
    </div>
  );
}
