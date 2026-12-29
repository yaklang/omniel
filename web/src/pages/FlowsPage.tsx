import React, { useCallback, useEffect, useState } from 'react';
import { buildPCAPUrl, fetchFlows } from '../api';
import { IconCheck, IconCopy, IconDownload, IconSearch } from '../components/Icons';
import {
  formatBytes,
  formatDurationNs,
  formatNumber,
  formatTCPFlags,
  formatTimeNs,
  shortCID,
} from '../format';
import type { Flow, PageResult } from '../types';

interface FlowsPageProps {
  initialProtocol?: string;
  initialIp?: string;
  manager: boolean;
  onOpenFlow: (cid: string, probe?: string) => void;
}

const PROTOCOLS = ['', 'tls', 'http', 'dns', 'ssh', 'smb2', 'mysql', 'redis', 'quic', 'grpc', 'rdp', 'ntp', 'icmp', 'tcp', 'udp'];
const TIME_PRESETS = [
  { label: '全部时间', ms: 0 },
  { label: '近 15m', ms: 15 * 60 * 1000 },
  { label: '近 1h', ms: 60 * 60 * 1000 },
  { label: '近 6h', ms: 6 * 60 * 60 * 1000 },
  { label: '近 24h', ms: 24 * 60 * 60 * 1000 },
];

export const FlowsPage: React.FC<FlowsPageProps> = ({ manager, initialProtocol = '', initialIp = '', onOpenFlow }) => {
  const [ip, setIp] = useState(initialIp);
  const [port, setPort] = useState('');
  const [protocol, setProtocol] = useState(initialProtocol);
  const [transport, setTransport] = useState('');
  const [communityId, setCommunityId] = useState('');
  const [timeRangeMs, setTimeRangeMs] = useState(0);
  const [sort, setSort] = useState('last_seen');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);

  const [data, setData] = useState<PageResult<Flow> | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloads, setReloads] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const [copiedCid, setCopiedCid] = useState<string | null>(null);

  useEffect(() => {
    setProtocol(initialProtocol);
    setIp(initialIp);
    setPage(1);
  }, [initialProtocol, initialIp]);

  const load = useCallback(
    (signal: AbortSignal) => {
      setLoading(true);
      setErr(null);
      const startNs = timeRangeMs > 0 ? (Date.now() - timeRangeMs) * 1e6 : undefined;
      fetchFlows(
        {
          start_ns: startNs,
          ip: ip.trim() || undefined,
          port: port.trim() || undefined,
          protocol: protocol || undefined,
          transport: transport || undefined,
          community_id: communityId.trim() || undefined,
          sort,
          order: 'desc',
          page,
          page_size: pageSize,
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
    [ip, port, protocol, transport, communityId, timeRangeMs, sort, page, pageSize],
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

  const handleReset = () => {
    setIp('');
    setPort('');
    setProtocol('');
    setTransport('');
    setCommunityId('');
    setTimeRangeMs(0);
    setSort('last_seen');
    setPage(1);
  };

  const copyCID = (e: React.MouseEvent, cid: string) => {
    e.stopPropagation();
    navigator.clipboard?.writeText(cid);
    setCopiedCid(cid);
    setTimeout(() => setCopiedCid(null), 1500);
  };

  const protocolOptions = PROTOCOLS.includes(initialProtocol) ? PROTOCOLS : [...PROTOCOLS, initialProtocol];
  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">会话检索</h1>
          <p className="page-sub">
            按时间、IP、端口、应用协议与 Community ID v1 检索全流量网络会话，支持一键 PCAP 回溯下载
          </p>
        </div>
      </div>

      <form className="filter-bar" onSubmit={handleSubmit}>
        <select
          className="select"
          value={timeRangeMs}
          onChange={(e) => {
            setTimeRangeMs(Number(e.target.value));
            setPage(1);
          }}
        >
          {TIME_PRESETS.map((p) => (
            <option key={p.label} value={p.ms}>
              {p.label}
            </option>
          ))}
        </select>

        <input
          className="input input-md mono"
          placeholder="IP 地址 (源或目的)"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
        />
        <input
          className="input input-sm mono"
          placeholder="端口"
          value={port}
          onChange={(e) => setPort(e.target.value)}
        />
        <select
          className="select"
          value={protocol}
          onChange={(e) => {
            setProtocol(e.target.value);
            setPage(1);
          }}
        >
          {protocolOptions.map((p) => (
            <option key={p} value={p}>
              {p ? p.toUpperCase() : '全部应用协议'}
            </option>
          ))}
        </select>
        <select
          className="select"
          value={transport}
          onChange={(e) => {
            setTransport(e.target.value);
            setPage(1);
          }}
        >
          <option value="">全部传输层</option>
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
          <option value="icmp">ICMP</option>
        </select>
        <input
          className="input input-lg mono"
          placeholder="Community ID (1:...)"
          value={communityId}
          onChange={(e) => setCommunityId(e.target.value)}
        />
        <select
          className="select"
          value={sort}
          onChange={(e) => {
            setSort(e.target.value);
            setPage(1);
          }}
        >
          <option value="last_seen">按最近活跃</option>
          <option value="bytes">按总字节数</option>
          <option value="packets">按总包数</option>
          <option value="first_seen">按开始时间</option>
        </select>

        <button type="submit" className="btn btn-primary" disabled={loading}>
          <IconSearch size={14} />
          <span>检索</span>
        </button>
        <button type="button" className="btn" onClick={handleReset}>
          重置
        </button>
      </form>

      {err && <div className="error-banner">查询失败：{err}</div>}

      <section className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>最近时间 (UTC)</th>
                {manager && <th>探针</th>}
                <th>协议</th>
                <th>源 → 目的</th>
                <th>双向流量</th>
                <th>持续 / 标志</th>
                <th>Community ID</th>
                <th>告警</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {!data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={manager ? 9 : 8} className="empty-inline">
                    {loading ? '正在查询会话…' : '没有匹配当前条件的会话'}
                  </td>
                </tr>
              ) : (
                data.items.map((fl) => {
                  const flags = formatTCPFlags((fl.tcp_flags_c2s ?? 0) | (fl.tcp_flags_s2c ?? 0));
                  return (
                    <tr
                      key={`${fl.probe}/${fl.community_id}/${fl.first_seen_ns}`}
                      className="clickable"
                      onClick={() => onOpenFlow(fl.community_id, fl.probe)}
                    >
                      <td className="mono text-2" style={{ whiteSpace: 'nowrap' }}>
                        {formatTimeNs(fl.last_seen_ns).replace(' UTC', '')}
                      </td>
                      {manager && <td className="mono">{fl.probe}</td>}
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <span className="badge badge-proto" style={{ marginRight: 5 }}>
                          {fl.application_protocol || fl.transport}
                        </span>
                        <span className="badge badge-trans">{fl.transport}</span>
                      </td>
                      <td className="mono">
                        <span className="endpoint">
                          <span>
                            {fl.src_ip}
                            {fl.src_port ? `:${fl.src_port}` : ''}
                          </span>
                          <span className="arrow-sep">→</span>
                          <span>
                            {fl.dst_ip}
                            {fl.dst_port ? `:${fl.dst_port}` : ''}
                          </span>
                        </span>
                      </td>
                      <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                        <div>{formatBytes(fl.total_bytes)}</div>
                        <div className="text-3" style={{ fontSize: 11 }}>
                          ↑{formatNumber(fl.packets_c2s)} / ↓{formatNumber(fl.packets_s2c)} pkts
                        </div>
                      </td>
                      <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                        <div>{formatDurationNs(fl.duration_ns)}</div>
                        <div style={{ display: 'flex', gap: 3, marginTop: 2 }}>
                          {flags.slice(0, 4).map((f) => (
                            <span key={f} className="badge-flag">
                              {f}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="cid-chip"
                          title={fl.community_id}
                          onClick={(e) => copyCID(e, fl.community_id)}
                        >
                          <span>{shortCID(fl.community_id)}</span>
                          {copiedCid === fl.community_id ? (
                            <IconCheck size={12} />
                          ) : (
                            <IconCopy size={12} />
                          )}
                        </button>
                      </td>
                      <td>
                        {fl.alert_count > 0 ? (
                          <span className="badge badge-critical">{fl.alert_count} 条告警</span>
                        ) : (
                          <span className="text-3">—</span>
                        )}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="btn-ghost-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              onOpenFlow(fl.community_id, fl.probe);
                            }}
                          >
                            详情
                          </button>
                          <a
                            href={buildPCAPUrl(fl.community_id, fl.first_seen_ns, fl.last_seen_ns, fl.vlan ?? 0, fl.probe)}
                            className="btn-icon"
                            title="一键下载 PCAP"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <IconDownload size={14} />
                          </a>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="pager">
          <span>
            共 <strong className="mono">{data?.total ?? 0}</strong> 条会话 · 第{' '}
            <strong className="mono">{page}</strong> / {totalPages} 页
          </span>
          <div className="pager-controls">
            <select
              className="select"
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setPage(1);
              }}
            >
              <option value={15}>15 条/页</option>
              <option value={25}>25 条/页</option>
              <option value={50}>50 条/页</option>
            </select>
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
