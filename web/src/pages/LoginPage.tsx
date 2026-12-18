import React, { useState } from 'react';
import { authApi, type Me } from '../auth';

export const LoginPage: React.FC<{ onLogin: (me: Me) => void }> = ({ onLogin }) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    authApi
      .login(username.trim(), password)
      .then(onLogin)
      .catch((e: Error & { status?: number }) => {
        setErr(
          e.status === 401
            ? '用户名或密码错误'
            : e.status === 429
              ? '失败次数过多，账户或来源地址已临时锁定，请 15 分钟后再试'
              : e.message,
        );
        setPassword('');
      })
      .finally(() => setBusy(false));
  };

  return (
    <div className="login-wrap">
      <form className="login-card panel" onSubmit={submit}>
        <div className="brand">
          <div className="brand-mark">O</div>
          <div>
            <div className="brand-name">Omniel</div>
            <div className="brand-sub">Full-Traffic Analysis</div>
          </div>
        </div>
        <label className="form-field">
          <span>用户名</span>
          <input
            className="input"
            autoComplete="username"
            autoFocus
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
        </label>
        <label className="form-field">
          <span>密码</span>
          <input
            className="input"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        {err && <div className="error-banner">{err}</div>}
        <button type="submit" className="btn btn-primary" disabled={busy || !username || !password}>
          {busy ? '登录中…' : '登录'}
        </button>
      </form>
    </div>
  );
};
