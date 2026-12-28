import {
  Code2,
  ExternalLink,
  LogOut,
  Menu,
  Moon,
  Shield,
  ShieldCheck,
  Sun,
  User,
  X,
} from 'lucide-react';
import React, { useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import { apiRequest, getInitials } from '../lib/api';

export function Layout({ children }: { children: React.ReactNode }) {
  const { config, darkMode, toggleDarkMode, refresh } = useApp();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const brand = config?.providerName ?? 'NSID';
  const user = config?.user;

  const handleLogout = async () => {
    await apiRequest('/api/auth/logout', { method: 'POST', body: {} });
    await refresh();
    navigate('/login');
  };

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-sm font-medium transition ${
      isActive
        ? 'bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
    }`;

  return (
    <div className="flex min-h-screen flex-col bg-slate-50 dark:bg-slate-950">
      <header className="sticky top-0 z-30 border-b border-slate-200/80 bg-white/90 backdrop-blur-md dark:border-slate-800 dark:bg-slate-900/90">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-6">
            <Link to="/" className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-blue-600 text-white shadow-sm">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <span className="text-lg font-bold tracking-tight text-slate-900 dark:text-white">
                {brand}
              </span>
            </Link>

            {user && (
              <nav className="hidden items-center gap-1 md:flex">
                <NavLink to="/account" className={navClass}>
                  <User className="h-4 w-4" />
                  Account
                </NavLink>
                {(config?.allowSelfServiceDevelopers ||
                  user.role === 'developer' ||
                  user.role === 'admin') && (
                  <NavLink to="/developer" className={navClass}>
                    <Code2 className="h-4 w-4" />
                    Developer Console
                  </NavLink>
                )}
                {user.role === 'admin' && (
                  <NavLink to="/admin" className={navClass}>
                    <Shield className="h-4 w-4" />
                    Admin
                  </NavLink>
                )}
              </nav>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            {config?.demoClientOrigin && (
              <a
                href={config.demoClientOrigin}
                target="_blank"
                rel="noreferrer"
                className="hidden items-center gap-1.5 rounded-xl border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-600 transition hover:border-blue-300 hover:text-blue-600 sm:inline-flex dark:border-slate-700 dark:text-slate-300 dark:hover:border-blue-500 dark:hover:text-blue-400"
              >
                Demo App
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            )}

            <button
              type="button"
              onClick={toggleDarkMode}
              aria-label="Toggle theme"
              className="rounded-xl p-2 text-slate-600 transition hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            {user ? (
              <div className="hidden items-center gap-3 md:flex">
                <Link
                  to="/select-account"
                  className="flex items-center gap-2.5 rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 transition hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-800/60 dark:hover:bg-slate-800"
                >
                  <div className="flex h-7 w-7 items-center justify-center rounded-full bg-blue-600 text-xs font-bold text-white">
                    {getInitials(user.name)}
                  </div>
                  <div className="text-left leading-tight">
                    <div className="max-w-[140px] truncate text-xs font-semibold text-slate-900 dark:text-white">
                      {user.name}
                    </div>
                    <div className="max-w-[140px] truncate text-[11px] text-slate-500 dark:text-slate-400">
                      {user.email}
                    </div>
                  </div>
                </Link>
                <button
                  type="button"
                  onClick={handleLogout}
                  title="Sign out"
                  className="rounded-xl p-2 text-slate-500 transition hover:bg-red-50 hover:text-red-600 dark:text-slate-400 dark:hover:bg-red-950/40 dark:hover:text-red-400"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <div className="hidden items-center gap-2 md:flex">
                <Link to="/login" className="btn-secondary py-2">
                  Sign in
                </Link>
                {config?.allowRegistration && (
                  <Link to="/signup" className="btn-primary py-2">
                    Get started
                  </Link>
                )}
              </div>
            )}

            <button
              type="button"
              onClick={() => setMobileOpen((o) => !o)}
              className="rounded-xl p-2 text-slate-600 md:hidden dark:text-slate-300"
            >
              {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>
        </div>

        {mobileOpen && (
          <div className="border-t border-slate-200 bg-white px-4 py-3 md:hidden dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-col gap-1.5">
              {user ? (
                <>
                  <NavLink to="/account" className={navClass} onClick={() => setMobileOpen(false)}>
                    <User className="h-4 w-4" /> Account Portal
                  </NavLink>
                  <NavLink to="/developer" className={navClass} onClick={() => setMobileOpen(false)}>
                    <Code2 className="h-4 w-4" /> Developer Console
                  </NavLink>
                  {user.role === 'admin' && (
                    <NavLink to="/admin" className={navClass} onClick={() => setMobileOpen(false)}>
                      <Shield className="h-4 w-4" /> Admin Console
                    </NavLink>
                  )}
                  <button
                    type="button"
                    onClick={handleLogout}
                    className="mt-2 flex items-center gap-2 rounded-xl px-3.5 py-2 text-left text-sm font-medium text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-950/30"
                  >
                    <LogOut className="h-4 w-4" /> Sign out ({user.email})
                  </button>
                </>
              ) : (
                <div className="flex gap-2">
                  <Link to="/login" className="btn-secondary flex-1" onClick={() => setMobileOpen(false)}>
                    Sign in
                  </Link>
                  <Link to="/signup" className="btn-primary flex-1" onClick={() => setMobileOpen(false)}>
                    Create Account
                  </Link>
                </div>
              )}
            </div>
          </div>
        )}
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6 lg:px-8">{children}</main>

      <footer className="border-t border-slate-200/80 py-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
          <span>
            {brand} — Self-Hosted Enterprise OpenID Connect 1.0 &amp; OAuth 2.1 Identity Provider
          </span>
          <div className="flex flex-wrap items-center gap-4">
            <a href="/.well-known/openid-configuration" target="_blank" rel="noreferrer" className="hover:text-blue-600">
              OIDC Discovery
            </a>
            <a href="/oauth2/jwks.json" target="_blank" rel="noreferrer" className="hover:text-blue-600">
              JWKS
            </a>
            <a href="/readyz" target="_blank" rel="noreferrer" className="hover:text-blue-600">
              Health
            </a>
            <Link to="/device" className="hover:text-blue-600">
              Device Activation
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
