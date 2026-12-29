import React, { useCallback, useEffect, useState } from 'react';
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

  const resetPassword = (u: string) => {
    const pw = window.prompt(`为 ${u} 设置新密码（至少 10 位），其现有会话将下线：`);
    if (pw) run(authApi.updateUser(u, { password: pw }));
  };

  const remove = (u: string) => {
    if (window.confirm(`删除用户 ${u} 及其全部 API Token？`)) run(authApi.deleteUser(u));
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">用户与权限</h1>
          <p className="page-sub">
            只读观察员：概览与告警 · 分析师：另可检索会话和协议日志、下载 PCAP、查看资产清单（启用时），在探针端使用文件还原并下载文件 ·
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
                      {u.name === me.user && <span className="text-muted">（当前）</span>}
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
                    <td className="mono text-dim">{formatTimeNs(u.created_ns).replace(' UTC', '')}</td>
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
                        <button type="button" className="btn-ghost-xs" onClick={() => resetPassword(u.name)}>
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
