import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiRequest, setCsrfToken } from '../lib/api';

export interface UserProfile {
  id: string;
  email: string;
  username: string | null;
  name: string;
  givenName: string | null;
  familyName: string | null;
  picture: string | null;
  phoneNumber: string | null;
  emailVerified: boolean;
  phoneVerified: boolean;
  role: 'user' | 'developer' | 'admin';
  status: 'active' | 'suspended';
  totpEnabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface BrowserAccount {
  sessionId: string;
  userId: string;
  email: string;
  name: string;
  picture: string | null;
  role: string;
  isCurrent: boolean;
  authTime: number;
}

export interface PublicConfig {
  providerName: string;
  providerTagline: string;
  issuerUrl: string;
  allowRegistration: boolean;
  allowSelfServiceDevelopers: boolean;
  demoClientOrigin: string | null;
  csrfToken: string;
  authenticated: boolean;
  user: UserProfile | null;
  browserAccounts: BrowserAccount[];
}

interface AppContextValue {
  config: PublicConfig | null;
  loading: boolean;
  darkMode: boolean;
  toggleDarkMode: () => void;
  refresh: () => Promise<void>;
}

const AppContext = createContext<AppContextValue>({
  config: null,
  loading: true,
  darkMode: false,
  toggleDarkMode: () => {},
  refresh: async () => {},
});

export function AppProvider({ children }: { children: React.ReactNode }) {
  const [config, setConfig] = useState<PublicConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [darkMode, setDarkMode] = useState(() => {
    const saved = localStorage.getItem('nsid_theme');
    if (saved) return saved === 'dark';
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false;
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    localStorage.setItem('nsid_theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  const refresh = useCallback(async () => {
    try {
      const data = await apiRequest<PublicConfig>('/api/public/config');
      setCsrfToken(data.csrfToken);
      setConfig(data);
      document.title = `${data.providerName} — OpenID Connect Identity Provider`;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const toggleDarkMode = useCallback(() => {
    setDarkMode((prev) => !prev);
  }, []);

  return (
    <AppContext.Provider value={{ config, loading, darkMode, toggleDarkMode, refresh }}>
      {children}
    </AppContext.Provider>
  );
}

export function useApp() {
  return useContext(AppContext);
}
