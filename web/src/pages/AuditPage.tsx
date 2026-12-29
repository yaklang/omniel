import React, { useEffect, useState } from 'react';
import { authApi, type AuditEvent } from '../auth';
import { IconRefresh } from '../components/Icons';
import { formatTimeNs } from '../format';

const ACTIONS: Record<string, string> = {
  login: '登录',
  login_failed: '登录失败',
  login_locked: '登录被锁定',
  logout: '退出登录',
  query: '查询',
  platform_update: '配置产品对接',
  pcap_download: 'PCAP 下载',
  file_download: '文件下载',
  access_denied: '越权拒绝',
  password_change: '修改密码',
  user_create: '新建用户',
  user_update: '修改用户',
  user_delete: '删除用户',
  token_create: '创建 Token',
  token_delete: '吊销 Token',
};

const ALERTING = new Set(['login_failed', 'login_locked', 'access_denied']);

export const AuditPage: React.FC = () => {
  const [user, setUser] = useState('');
  const [action, setAction] = useState('');
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [reloads, setReloads] = useState(0);
  const [err, setErr] = useState<string | null>(null);

  // Refetch on action change; the user filter applies on submit.
  useEffect(() => {
    const ac = new AbortController();
    setErr(null);
    authApi
      .audit({ user: user.trim(), action, limit: 500 }, ac.signal)
      .then((res) => {
        if (!ac.signal.aborted) setEvents(res);
      })
      .catch((e: Error) => {
        if (!ac.signal.aborted) setErr(e.message);
      });
    return () => ac.abort();
  }, [action, reloads]);

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">审计日志</h1>
          <p className="page-sub">登录、查询参数、PCAP 下载、文件下载与用户变更，最新在前；完整历史见 auth.dir/audit.log</p>
        </div>
      </div>

      <form
        className="filter-bar"
        onSubmit={(e) => {
          e.preventDefault();
          setReloads((n) => n + 1);
        }}
      >
        <select className="select" value={action} onChange={(e) => setAction(e.target.value)}>
          <option value="">全部操作</option>
          {Object.entries(ACTIONS).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <input
          className="input input-md"
          placeholder="用户名"
          value={user}
          onChange={(e) => setUser(e.target.value)}
        />
        <button type="submit" className="btn btn-primary">
          <IconRefresh size={14} />
          <span>查询</span>
        </button>
      </form>

      {err && <div className="error-banner">{err}</div>}

      <section className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>时间 (UTC)</th>
                <th>用户</th>
                <th>来源</th>
                <th>操作</th>
                <th>对象</th>
                <th>参数摘要</th>
                <th>状态</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-inline">
                    暂无记录
                  </td>
                </tr>
              ) : (
                events.map((ev, i) => (
                  <tr key={`${ev.ts_ns}-${i}`}>
                    <td className="mono text-2" style={{ whiteSpace: 'nowrap' }}>
                      {formatTimeNs(ev.ts_ns).replace(' UTC', '')}
                    </td>
                    <td>
                      {ev.user || '—'}
                      {ev.via && ev.via !== 'session' && <div className="text-3 mono">{ev.via}</div>}
                    </td>
                    <td className="mono">{ev.ip}</td>
                    <td className={ALERTING.has(ev.action) ? 'text-danger' : ''}>
                      {ACTIONS[ev.action] ?? ev.action}
                    </td>
                    <td className="mono">{ev.target}</td>
                    <td className="mono audit-detail">{ev.detail}</td>
                    <td className={`mono ${ev.status >= 400 ? 'text-warn' : 'text-2'}`}>{ev.status}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
};
