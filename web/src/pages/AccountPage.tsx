import React, { useCallback, useEffect, useRef, useState } from 'react';
import { confirmDanger } from '../components/Confirm';
import { authApi, ROLE_LABEL, useAuth, type ApiToken } from '../auth';
import { formatTimeNs } from '../format';

export const AccountPage: React.FC = () => {
  const { me } = useAuth();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [pwMsg, setPwMsg] = useState<string | null>(null);

  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [tokenName, setTokenName] = useState('');
  const [tokenDays, setTokenDays] = useState(90);
  const [creating, setCreating] = useState(false);
  // Set at once, so a second submit before the next render is also ignored.
  const createPending = useRef(false);
  const [secret, setSecret] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(() => {
    authApi.tokens().then(setTokens, (e: Error) => setErr(e.message));
  }, []);
  useEffect(load, [load]);

  const changePassword = (e: React.FormEvent) => {
    e.preventDefault();
    setPwMsg(null);
    authApi
      .changePassword(current, next)
      .then(() => {
        setPwMsg('密码已修改，其他会话已下线');
        setCurrent('');
        setNext('');
      })
      .catch((e: Error) => setPwMsg(`修改失败：${e.message}`));
  };

  const createToken = (e: React.FormEvent) => {
    e.preventDefault();
    if (createPending.current || !tokenName.trim()) return;
    createPending.current = true;
    setErr(null);
    setCreating(true);
    authApi
      .createToken(tokenName.trim(), tokenDays)
      .then((t) => {
        setSecret(t.token);
        setTokenName('');
        load();
      })
      .catch((e: Error) => setErr(e.message))
      .finally(() => {
        createPending.current = false;
        setCreating(false);
      });
  };

  const revoke = async (id: string) => {
    if (!(await confirmDanger({ title: '吊销这个 Token？', body: '使用它的脚本会立即失效。', confirm: '吊销' }))) return;
    authApi.deleteToken(id).then(load, (e: Error) => setErr(e.message));
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">我的账户</h1>
          <p className="page-sub">
            {me.user} · {ROLE_LABEL[me.role]}
          </p>
        </div>
      </div>

      <div className="auth-grid">
        <section className="panel">
          <div className="panel-head">
            <h2 className="panel-title">修改密码</h2>
          </div>
          <form className="panel-body auth-form" onSubmit={changePassword}>
            <label className="form-field">
              <span>当前密码</span>
              <input
                className="input"
                type="password"
                autoComplete="current-password"
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
              />
            </label>
            <label className="form-field">
              <span>新密码（至少 10 位）</span>
              <input
                className="input"
                type="password"
                autoComplete="new-password"
                value={next}
                onChange={(e) => setNext(e.target.value)}
              />
            </label>
            {pwMsg && <div className="text-2">{pwMsg}</div>}
            <button type="submit" className="btn btn-primary" disabled={!current || next.length < 10}>
              修改密码
            </button>
          </form>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2 className="panel-title">API Token</h2>
            <span className="text-3">脚本用 Authorization: Bearer &lt;token&gt;，权限与本账户相同</span>
          </div>
          <form className="panel-body filter-bar" onSubmit={createToken}>
            <input
              className="input input-md"
              placeholder="用途，例如 siem-export"
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
            />
            <select
              className="select"
              value={tokenDays}
              onChange={(e) => setTokenDays(Number(e.target.value))}
            >
              <option value={30}>30 天</option>
              <option value={90}>90 天</option>
              <option value={365}>1 年</option>
              <option value={0}>永不过期</option>
            </select>
            <button type="submit" className="btn btn-primary" disabled={creating || !tokenName.trim()}>
              创建
            </button>
          </form>
          {secret && (
            <div className="panel-body token-secret">
              <div>新 Token 只显示这一次，请立即保存：</div>
              <code className="mono">{secret}</code>
            </div>
          )}
          {err && <div className="error-banner">{err}</div>}
          <TokenTable tokens={tokens} onRevoke={revoke} />
        </section>
      </div>
    </>
  );
};

export const TokenTable: React.FC<{ tokens: ApiToken[]; onRevoke: (id: string) => void }> = ({
  tokens,
  onRevoke,
}) => (
  <div className="table-wrap">
    <table className="data-table">
      <thead>
        <tr>
          <th>名称</th>
          <th>ID</th>
          <th>创建 (UTC)</th>
          <th>过期 (UTC)</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        {tokens.length === 0 ? (
          <tr>
            <td colSpan={5} className="empty-inline">
              暂无 Token
            </td>
          </tr>
        ) : (
          tokens.map((t) => (
            <tr key={t.id}>
              <td>{t.name}</td>
              <td className="mono">{t.id}</td>
              <td className="mono text-2">{formatTimeNs(t.created_ns).replace(' UTC', '')}</td>
              <td className="mono text-2">
                {t.expires_ns ? formatTimeNs(t.expires_ns).replace(' UTC', '') : '永不'}
              </td>
              <td>
                <button type="button" className="btn-ghost-xs" onClick={() => onRevoke(t.id)}>
                  吊销
                </button>
              </td>
            </tr>
          ))
        )}
      </tbody>
    </table>
  </div>
);
