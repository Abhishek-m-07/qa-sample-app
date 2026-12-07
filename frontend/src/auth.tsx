import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';

import { ApiError, type AuthCredential } from './api';
import type { UserProfile } from './types';

const STORAGE_KEY = 'mini-gauntlet.session';

interface SessionState {
  cred: AuthCredential;
  profile: UserProfile;
}

interface AuthContextValue {
  session: SessionState | null;
  notice: string | null;
  signIn: (cred: AuthCredential, profile: UserProfile) => void;
  signOut: (message?: string) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function loadSession(): SessionState | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    return raw ? (JSON.parse(raw) as SessionState) : null;
  } catch {
    return null;
  }
}

function persistSession(session: SessionState | null): void {
  try {
    if (session) {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(session));
    } else {
      sessionStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionState | null>(loadSession);
  const [notice, setNotice] = useState<string | null>(null);

  const signIn = useCallback((cred: AuthCredential, profile: UserProfile) => {
    const next = { cred, profile };
    persistSession(next);
    setSession(next);
    setNotice(null);
  }, []);

  const signOut = useCallback((message?: string) => {
    persistSession(null);
    setSession(null);
    setNotice(message ?? null);
  }, []);

  const value = useMemo(
    () => ({ session, notice, signIn, signOut }),
    [session, notice, signIn, signOut],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}

export function useSession(): SessionState {
  const { session } = useAuth();
  if (!session) {
    throw new Error('useSession requires an authenticated session');
  }
  return session;
}

export function useErrorHandler(): (err: unknown) => string {
  const { signOut } = useAuth();
  return useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) {
        signOut('Your session expired or credentials were rejected. Please sign in again.');
      }
      return err instanceof Error ? err.message : String(err);
    },
    [signOut],
  );
}
