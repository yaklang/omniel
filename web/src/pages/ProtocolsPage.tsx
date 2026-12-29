import React, { useCallback, useEffect, useState } from 'react';
import { buildPCAPUrl, fetchProtocols } from '../api';
import { IconDownload, IconSearch } from '../components/Icons';
import { ProtocolTree } from '../components/ProtocolTree';
import { formatTimeNs } from '../format';
import type { PageResult, ProtocolLog } from '../types';

interface ProtocolsPageProps {
  manager: boolean;
  onOpenFlow: (cid: string, probe?: string) => void;
}

const PROTOCOLS = ['', 'tls', 'http', 'dns', 'ssh', 'smb', 'ntlm', 'kerberos', 'ldap', 'mysql', 'redis', 'quic',
  'grpc', 'rdp', 'ntp', 'icmp', 'dhcp', 'mdns', 'llmnr', 'nbns', 'dcerpc', 'arp', 'postgresql', 'modbus', 'dnp3', 's7comm',
  'iec104', 'protocol_events'];

export const ProtocolsPage: React.FC<ProtocolsPageProps> = ({ manager, onOpenFlow }) => {
  const [protocol, setProtocol] = useState('');
  const [ip, setIp] = useState('');
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const [data, setData] = useState<PageResult<ProtocolLog> | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloads, setReloads] = useState(0);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(
    (signal: AbortSignal) => {
      setLoading(true);
      setErr(null);
      fetchProtocols(
        {
          protocol: protocol || undefined,
          ip: ip.trim() || undefined,
          q: q.trim() || undefined,
          page,
          page_size: 15,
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
    [protocol, ip, q, page],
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

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">协议日志</h1>
          <p className="page-sub">
            检索 shark 解析的各协议事件，支持在字段树内容中全文过滤（如 SNI、JA3、URI、SQL、QNAME）
          </p>
        </div>
      </div>

      <form className="filter-bar" onSubmit={handleSubmit}>
        <select
          className="select"
          value={protocol}
          onChange={(e) => {
            setProtocol(e.target.value);
            setPage(1);
          }}
        >
          {PROTOCOLS.map((p) => (
            <option key={p || 'all'} value={p}>
              {p ? p.toUpperCase() : '全部协议'}
            </option>
          ))}
        </select>
        <input
          className="input input-md mono"
          placeholder="IP 地址"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
        />
        <input
          className="input input-lg"
          placeholder="搜索摘要或字段内容 (如 sqlmap, exfil, JA3)"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <button type="submit" className="btn btn-primary" disabled={loading}>
          <IconSearch size={14} />
          <span>查询</span>
        </button>
        <button
          type="button"
          className="btn"
          onClick={() => {
            setProtocol('');
            setIp('');
            setQ('');
            setPage(1);
          }}
        >
          重置
        </button>
      </form>

      {err && <div className="error-banner">查询协议日志失败：{err}</div>}

      <section className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>时间 (UTC)</th>
                {manager && <th>探针</th>}
                <th>协议</th>
                <th>端点</th>
                <th>事件摘要</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {!data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={manager ? 6 : 5} className="empty-inline">
                    {loading ? '正在查询协议日志…' : '没有匹配的协议日志'}
                  </td>
                </tr>
              ) : (
                data.items.map((pl) => {
                  const rowId = `${pl.probe}/${pl.id}`;
                  const isOpen = expandedId === rowId;
                  return (
                    <React.Fragment key={rowId}>
                      <tr
                        className="clickable"
                        onClick={() => setExpandedId(isOpen ? null : rowId)}
                      >
                        <td className="mono text-2" style={{ whiteSpace: 'nowrap' }}>
                          {formatTimeNs(pl.ts_ns).replace(' UTC', '')}
                        </td>
                        {manager && <td className="mono">{pl.probe}</td>}
                        <td>
                          <span className="badge badge-proto">{pl.protocol}</span>
                        </td>
                        <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                          {pl.src_ip}:{pl.src_port} → {pl.dst_ip}:{pl.dst_port}
                        </td>
                        <td className="mono">{pl.summary}</td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <div style={{ display: 'flex', gap: 6 }}>
                            <button
                              type="button"
                              className="btn-ghost-xs"
                              onClick={(e) => {
                                e.stopPropagation();
                                onOpenFlow(pl.community_id, pl.probe);
                              }}
                            >
                              所属会话
                            </button>
                            <a
                              href={buildPCAPUrl(pl.community_id, undefined, undefined, pl.vlan, pl.probe)}
                              className="btn-icon"
                              title="下载 PCAP"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <IconDownload size={14} />
                            </a>
                          </div>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr>
                          <td colSpan={manager ? 6 : 5} style={{ background: 'var(--surface-2)', padding: 12 }}>
                            <ProtocolTree fields={pl.fields} defaultExpandDepth={2} />
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="pager">
          <span>
            共 <strong className="mono">{data?.total ?? 0}</strong> 条协议日志 · 第{' '}
            <strong className="mono">{page}</strong> / {totalPages} 页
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
