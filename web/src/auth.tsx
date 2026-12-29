import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { LoginPage } from './pages/LoginPage';
import './auth.css';

export type Role = 'viewer' | 'analyst' | 'admin';

export interface Me {
  user: string;
  role: Role;
  via: string;
}

export interface ApiToken {
  id: string;
  name: string;
  created_ns: number;
  expires_ns?: number;
}

export interface UserInfo {
  name: string;
  role: Role;
  disabled: boolean;
  created_ns: number;
  tokens: ApiToken[];
}

export interface AuditEvent {
  ts_ns: number;
  user?: string;
  role?: Role;
  via?: string;
  ip: string;
  action: string;
  target?: string;
  detail?: string;
  status: number;
}

export const ROLE_LABEL: Record<Role, string> = {
  viewer: '只读观察员',
  analyst: '分析师',
  admin: '管理员',
};

const RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };

/** atLeast reports whether role includes min (admin ⊃ analyst ⊃ viewer). */
export function atLeast(role: Role | undefined, min: Role): boolean {
  return !!role && RANK[role] >= RANK[min];
}

/** Fired when a 401 means there is no session; the gate shows the login page. */
export const UNAUTHORIZED_EVENT = 'omniel-unauthorized';

/** Fired by any API call answered with 403; the gate reloads the user, whose role may have changed. */
export const FORBIDDEN_EVENT = 'omniel-forbidden';

const ME_URL = '/api/v1/auth/me';
const PASSWORD_URL = '/api/v1/auth/password';

export async function call<T>(method: string, url: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, {
    method,
    headers: {
      'X-Requested-With': 'omniel',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });
  if (res.status === 401 && url === PASSWORD_URL) {
    // Also the answer to a wrong current password: /me fires the event if the session is gone.
    authApi.me().catch(() => {});
  } else if (res.status === 401 && !url.endsWith('/login')) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
  if (res.status === 403 && url !== ME_URL) {
    window.dispatchEvent(new Event(FORBIDDEN_EVENT));
  }
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const b = (await res.json()) as { error?: string };
      if (b.error) msg = b.error;
    } catch {
      // non-JSON error body
    }
    throw Object.assign(new Error(msg), { status: res.status });
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

export const authApi = {
  me: () => call<Me>('GET', ME_URL),
  login: (username: string, password: string) =>
    call<Me>('POST', '/api/v1/auth/login', { username, password }),
  logout: () => call<void>('POST', '/api/v1/auth/logout'),
  changePassword: (current: string, next: string) =>
    call<void>('POST', PASSWORD_URL, { current, new: next }),
  tokens: () => call<ApiToken[]>('GET', '/api/v1/auth/tokens'),
  createToken: (name: string, expiresDays: number) =>
    call<ApiToken & { token: string }>('POST', '/api/v1/auth/tokens', {
      name,
      expires_days: expiresDays,
    }),
  deleteToken: (id: string) => call<void>('DELETE', `/api/v1/auth/tokens/${encodeURIComponent(id)}`),
  users: () => call<UserInfo[]>('GET', '/api/v1/auth/users'),
  createUser: (name: string, role: Role, password: string) =>
    call<UserInfo>('POST', '/api/v1/auth/users', { name, role, password }),
  updateUser: (name: string, patch: { role?: Role; password?: string; disabled?: boolean }) =>
    call<UserInfo>('PATCH', `/api/v1/auth/users/${encodeURIComponent(name)}`, patch),
  deleteUser: (name: string) => call<void>('DELETE', `/api/v1/auth/users/${encodeURIComponent(name)}`),
  deleteUserToken: (name: string, id: string) =>
    call<void>(
      'DELETE',
      `/api/v1/auth/users/${encodeURIComponent(name)}/tokens/${encodeURIComponent(id)}`,
    ),
  audit: (q: { user?: string; action?: string; limit?: number }, signal?: AbortSignal) => {
    const sp = new URLSearchParams();
    if (q.user) sp.set('user', q.user);
    if (q.action) sp.set('action', q.action);
    if (q.limit) sp.set('limit', String(q.limit));
    return call<AuditEvent[]>('GET', `/api/v1/auth/audit?${sp}`, undefined, signal);
  },
};

interface AuthState {
  me: Me;
  logout: () => void;
}

const AuthContext = createContext<AuthState | null>(null);

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth outside AuthGate');
  return ctx;
}

/** AuthGate renders the login page until a session exists, then children. */
export const AuthGate: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [me, setMe] = useState<Me | null | undefined>(undefined);

  useEffect(() => {
    authApi.me().then(setMe, () => setMe(null));
    const onUnauthorized = () => setMe(null);
    // Keeps the login page if the session ended while the request was running.
    const onForbidden = () => authApi.me().then((next) => setMe((cur) => cur && next), () => {});
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    window.addEventListener(FORBIDDEN_EVENT, onForbidden);
    return () => {
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
      window.removeEventListener(FORBIDDEN_EVENT, onForbidden);
    };
  }, []);

  const logout = useCallback(() => {
    authApi.logout().finally(() => setMe(null));
  }, []);

  if (me === undefined) return null;
  if (me === null) return <LoginPage onLogin={setMe} />;
  return <AuthContext.Provider value={{ me, logout }}>{children}</AuthContext.Provider>;
};
