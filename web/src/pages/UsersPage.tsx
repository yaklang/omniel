import React, { useCallback, useEffect, useState } from 'react';
import { confirmDanger } from '../components/Confirm';
import { authApi, ROLE_LABEL, useAuth, type Role, type UserInfo } from '../auth';
import { formatTimeNs } from '../format';
import { TokenTable } from './AccountPage';

const ROLES: Role[] = ['viewer', 'analyst', 'admin'];

export const UsersPage: React.FC = () => {
  const { me } = useAuth();
  const [users, setUsers] = useState<UserInfo[]>([]);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [password, setPassword] = useState('');

  const load = useCallback(() => {
    authApi.users().then(setUsers, (e: Error) => setErr(e.message));
  }, []);
  useEffect(load, [load]);

  const run = (p: Promise<unknown>) => {
    setErr(null);
    p.then(load, (e: Error) => setErr(e.message));
  };

  const create = (e: React.FormEvent) => {
    e.preventDefault();
    const username = name.trim();
    if (username === '.' || username === '..') {
      setErr('用户名不能是 “.” 或 “..”');
      return;
    }
    run(
      authApi.createUser(username, role, password).then(() => {
        setName('');
        setPassword('');
      }),
    );
  };

  const [target, setTarget] = useState('');
  const dialog = React.useRef<HTMLDialogElement>(null);
  const resetPassword = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const password = String(new FormData(e.currentTarget).get('password'));
    dialog.current?.close();
    run(authApi.updateUser(target, { password }));
  };

  const remove = async (u: string) => {
    if (await confirmDanger({ title: `删除用户 ${u}？`, body: '该用户的全部 API Token 一并删除。', confirm: '删除' })) run(authApi.deleteUser(u));
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">用户管理</h1>
          <p className="page-sub">
            只读观察员：总览与告警 · 分析师：另可检索会话和协议日志、下载 PCAP、查看资产清单（启用时），在探针端使用文件还原并下载文件 ·
            管理员：另可管理用户、查看审计，在管理端管理探针和下发配置
          </p>
        </div>
      </div>

      <form className="filter-bar" onSubmit={create}>
        <input
          className="input input-md"
          placeholder="用户名"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <select className="select" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r]}
            </option>
          ))}
        </select>
        <input
          className="input input-md"
          type="password"
          autoComplete="new-password"
          placeholder="初始密码（至少 10 位）"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <button type="submit" className="btn btn-primary" disabled={!name.trim() || password.length < 10}>
          新建用户
        </button>
      </form>

      <dialog ref={dialog} className="dialog" aria-labelledby="reset-title"
        onClose={() => { dialog.current?.querySelector('form')?.reset(); setTarget(''); }}>
        <form onSubmit={resetPassword}>
          <h2 id="reset-title">重置 {target} 的密码</h2>
          <p className="text-2">重置后，该用户的现有会话将下线。</p>
          <input className="input" type="password" name="password" autoComplete="new-password"
            aria-label="新密码" placeholder="新密码（至少 10 位）" minLength={10} required autoFocus />
          <div className="dialog-foot">
            <button type="button" className="btn" onClick={() => dialog.current?.close()}>取消</button>
            <button type="submit" className="btn btn-primary">重置</button>
          </div>
        </form>
      </dialog>

      {err && <div className="error-banner">{err}</div>}

      <section className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>用户</th>
                <th>角色</th>
                <th>状态</th>
                <th>创建 (UTC)</th>
                <th>API Token</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <React.Fragment key={u.name}>
                  <tr>
                    <td style={{ fontWeight: 500 }}>
                      {u.name}
                      {u.name === me.user && <span className="text-3">（当前）</span>}
                    </td>
                    <td>
                      <select
                        className="select"
                        value={u.role}
                        onChange={(e) => run(authApi.updateUser(u.name, { role: e.target.value as Role }))}
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {ROLE_LABEL[r]}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className={u.disabled ? 'text-danger' : 'text-teal'}>
                      {u.disabled ? '已停用' : '正常'}
                    </td>
                    <td className="mono text-2">{formatTimeNs(u.created_ns).replace(' UTC', '')}</td>
                    <td>
                      <button
                        type="button"
                        className={`btn-ghost-xs ${open === u.name ? 'active' : ''}`}
                        onClick={() => setOpen(open === u.name ? null : u.name)}
                      >
                        {u.tokens.length} 个
                      </button>
                    </td>
                    <td style={{ whiteSpace: 'nowrap' }}>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className="btn-ghost-xs"
                          onClick={() => run(authApi.updateUser(u.name, { disabled: !u.disabled }))}
                        >
                          {u.disabled ? '启用' : '停用'}
                        </button>
                        <button type="button" className="btn-ghost-xs" onClick={() => { setTarget(u.name); dialog.current?.showModal(); }}>
                          重置密码
                        </button>
                        <button type="button" className="btn-ghost-xs" onClick={() => remove(u.name)}>
                          删除
                        </button>
                      </div>
                    </td>
                  </tr>
                  {open === u.name && (
                    <tr>
                      <td colSpan={6}>
                        <TokenTable
                          tokens={u.tokens}
                          onRevoke={(id) => run(authApi.deleteUserToken(u.name, id))}
                        />
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
};
