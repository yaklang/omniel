import React, { useCallback, useEffect, useState } from 'react';
import { buildPCAPUrl, fetchAlerts } from '../api';
import { IconDownload, IconSearch } from '../components/Icons';
import { formatTimeNs, severityLabel } from '../format';
import type { AlertPageResult, Severity } from '../types';

interface AlertsPageProps {
  manager: boolean;
  onOpenFlow?: (cid: string, probe?: string) => void; // absent when the user may not query flows
}

const SEVERITIES: Severity[] = ['high', 'medium', 'low'];
const SOURCE_LABEL: Record<string, string> = { suricata: 'Suricata', rule: '内置规则', intel: '威胁情报' };

export const AlertsPage: React.FC<AlertsPageProps> = ({ manager, onOpenFlow }) => {
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');
  const [ip, setIp] = useState('');
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);

  const [data, setData] = useState<AlertPageResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloads, setReloads] = useState(0);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(
    (signal: AbortSignal) => {
      setLoading(true);
      setErr(null);
      fetchAlerts(
        {
          severity: severity || undefined,
          source: source || undefined,
          ip: ip.trim() || undefined,
          q: q.trim() || undefined,
          page,
          page_size: 20,
        },
        signal,
      )
        .then((res) => {
          if (!signal.aborted) setData(res);
        })
        .catch((e: Error) => {
          if (!signal.aborted) setErr(e.message);
        })
        .finally(() => {
          if (!signal.aborted) setLoading(false);
        });
    },
    [severity, source, ip, q, page],
  );

  useEffect(() => {
    const ac = new AbortController();
    load(ac.signal);
    return () => ac.abort();
  }, [load, reloads]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setReloads((n) => n + 1);
  };

  const toggleSeverity = (s: Severity) => {
    setSeverity((cur) => (cur === s ? '' : s));
    setPage(1);
  };

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">告警</h1>
          <p className="page-sub">检测规则与威胁情报在流量中的命中</p>
        </div>
      </div>

      <form className="filter-bar" onSubmit={handleSubmit}>
        <div className="sev-strip">
          {SEVERITIES.map((s) => (
            <button
              key={s}
              type="button"
              className={`sev-card ${severity === s ? 'active' : ''}`}
              aria-pressed={severity === s}
              onClick={() => toggleSeverity(s)}
            >
              <span className={`sev-dot sev-${s}`} />
              {severityLabel(s)}
              <span className="sev-count">{data?.severity_counts?.[s] ?? 0}</span>
            </button>
          ))}
        </div>
        <select
          className="select"
          value={source}
          onChange={(e) => {
            setSource(e.target.value);
            setPage(1);
          }}
        >
          <option value="">全部引擎</option>
          <option value="suricata">Suricata</option>
          <option value="rule">内置规则</option>
          <option value="intel">威胁情报</option>
        </select>
        <input
          className="input input-sm"
          placeholder="IP 地址"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
        />
        <input
          className="input input-lg"
          placeholder="搜索告警、分类或 Community ID"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <button type="submit" className="btn btn-primary" disabled={loading}>
          <IconSearch size={14} />
          <span>筛选</span>
        </button>
        <button
          type="button"
          className="btn"
          onClick={() => {
            setSeverity('');
            setSource('');
            setIp('');
            setQ('');
            setPage(1);
          }}
        >
          重置
        </button>
      </form>

      {err && <div className="error-banner">加载告警失败：{err}</div>}

      <section className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>时间 (UTC)</th>
                {manager && <th>探针</th>}
                <th>等级</th>
                <th>告警</th>
                <th>分类</th>
                <th>来源地址</th>
                <th>目的地址</th>
                {onOpenFlow && <th />}
              </tr>
            </thead>
            <tbody>
              {!data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={6 + (manager ? 1 : 0) + (onOpenFlow ? 1 : 0)} className="empty-inline">
                    {loading ? '加载中' : '没有符合条件的告警'}
                  </td>
                </tr>
              ) : (
                data.items.map((al) => (
                  <tr
                    key={`${al.probe}/${al.id}`}
                    className={onOpenFlow ? 'clickable' : ''}
                    onClick={() => onOpenFlow?.(al.community_id, al.probe)}
                  >
                    <td className="mono text-2" style={{ whiteSpace: 'nowrap' }}>
                      {formatTimeNs(al.ts_ns).replace(' UTC', '')}
                    </td>
                    {manager && <td className="mono">{al.probe}</td>}
                    <td>
                      <span className={`badge badge-${al.severity}`}>
                        {severityLabel(al.severity)}
                      </span>
                    </td>
                    <td>
                      <div style={{ fontWeight: 500 }}>{al.signature}</div>
                      <div className="mono text-3" style={{ fontSize: 11 }}>
                        SID {al.signature_id} · {(al.app_proto || al.type).toUpperCase()}
                      </div>
                    </td>
                    <td>
                      <div>{al.category}</div>
                      <div className="text-3" style={{ fontSize: 11 }}>
                        {SOURCE_LABEL[al.source] ?? al.source}
                      </div>
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {al.src_ip}:{al.src_port}
                      {al.forwarded_for && (
                        <div className="text-3" style={{ fontSize: 11 }}>
                          转发自 {al.forwarded_for}
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {al.dst_ip}:{al.dst_port}
                    </td>
                    {onOpenFlow && (
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'flex', gap: 4, justifyContent: 'flex-end' }}>
                          <button
                            type="button"
                            className="btn-ghost-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              onOpenFlow(al.community_id, al.probe);
                            }}
                          >
                            关联会话
                          </button>
                          <a
                            href={buildPCAPUrl(al.community_id, undefined, undefined, al.vlan, al.probe)}
                            className="btn-icon"
                            title="下载 PCAP"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <IconDownload size={14} />
                          </a>
                        </div>
                      </td>
                    )}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="pager">
          <span>
            共 <strong>{data?.total ?? 0}</strong> 条 · 第 {page} / {totalPages} 页
          </span>
          <div className="pager-controls">
            <button
              type="button"
              className="btn"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
            >
              上一页
            </button>
            <button
              type="button"
              className="btn"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
            >
              下一页
            </button>
          </div>
        </div>
      </section>
    </>
  );
};
