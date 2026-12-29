import React, { useCallback, useEffect, useState } from 'react';
import { buildPCAPUrl, fetchOverview } from '../api';
import { IconDownload, IconRefresh } from '../components/Icons';
import { TrafficChart } from '../components/TrafficChart';
import {
  formatBps,
  formatBytes,
  formatNumber,
  formatPps,
  formatTimeNs,
  severityLabel,
} from '../format';
import type { Overview } from '../types';

interface OverviewPageProps {
  manager: boolean;
  windowedDrops: boolean;
  // Absent when the user may not query flows.
  onOpenFlow?: (cid: string, probe?: string) => void;
  onFilterProtocol?: (proto: string) => void;
  onGoAlerts: () => void;
}

const WINDOWS = ['15m', '1h', '6h', '24h'] as const;

export const OverviewPage: React.FC<OverviewPageProps> = ({
  manager,
  windowedDrops,
  onOpenFlow,
  onFilterProtocol,
  onGoAlerts,
}) => {
  const [windowKey, setWindowKey] = useState<string>('1h');
  const [data, setData] = useState<Overview | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloads, setReloads] = useState(0);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(
    (signal: AbortSignal) => {
      setLoading(true);
      setErr(null);
      fetchOverview(windowKey, signal)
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
    [windowKey],
  );

  useEffect(() => {
    const ac = new AbortController();
    load(ac.signal);
    return () => ac.abort();
  }, [load, reloads]);

  const peakBps = data ? Math.max(...data.timeline.map((p) => p.bps), 0) : 0;
  const totalProtoBytes = data ? data.protocols.reduce((acc, p) => acc + p.bytes, 0) : 0;

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">总览</h1>
          <p className="page-sub">
            全流量采集吞吐、协议分布、丢包监控与高危告警
            {data ? ` · 更新于 ${formatTimeNs(data.generated_at_ns)}` : ''}
          </p>
        </div>
        <div className="head-actions">
          <div className="seg-group" role="group" aria-label="时间范围">
            {WINDOWS.map((w) => (
              <button
                key={w}
                type="button"
                className={`seg-btn ${windowKey === w ? 'active' : ''}`}
                onClick={() => setWindowKey(w)}
              >
                {w}
              </button>
            ))}
          </div>
          <button type="button" className="btn" onClick={() => setReloads((n) => n + 1)} disabled={loading}>
            <IconRefresh size={14} />
            <span>刷新</span>
          </button>
        </div>
      </div>

      {err && <div className="error-banner">加载概览失败：{err}</div>}
      {data?.error && <div className="error-banner">历史数据查询失败，仅显示实时统计：{data.error}</div>}

      {data && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">实时吞吐速率</div>
              <div className="kpi-value mono text-teal">{formatBps(data.metrics.bps)}</div>
              <div className="kpi-sub mono">
                <span>窗口峰值 {formatBps(peakBps)}</span>
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-label">数据包处理速率</div>
              <div className="kpi-value mono">{formatPps(data.metrics.pps)}</div>
              <div className="kpi-sub">
                <span>AF_PACKET {data.metrics.capture_cores} 核并行解析</span>
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-label">
                {windowedDrops ? `丢包统计 (${windowKey})` : manager ? '在线探针自启动累计丢包' : '自启动累计丢包'}
              </div>
              <div
                className={`kpi-value mono ${
                  data.metrics.drop_rate > 0.001 ? 'text-danger' : 'text-warn'
                }`}
              >
                {formatNumber(data.metrics.dropped_packets)} pkts
              </div>
              <div className="kpi-sub mono">
                <span>{windowedDrops ? '丢包率' : '最近采样丢包率'} {(data.metrics.drop_rate * 100).toFixed(5)}%</span>
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-label">活跃流 / 窗口告警</div>
              <div className="kpi-value mono">{formatNumber(data.metrics.active_flows)}</div>
              <div className="kpi-sub">
                <span className="badge badge-high">
                  高危 {data.metrics.alerts_by_severity.high ?? 0}
                </span>
                <span className="badge badge-medium">
                  中危 {data.metrics.alerts_by_severity.medium ?? 0}
                </span>
                <span className="badge badge-low">
                  低危 {data.metrics.alerts_by_severity.low ?? 0}
                </span>
              </div>
            </div>
          </div>

          <div className="grid-main">
            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">{windowedDrops ? '吞吐速率与丢包趋势' : '吞吐速率趋势'}</h2>
                <span className="mono text-3">{data.timeline.length} 个采样桶</span>
              </div>
              <div className="panel-body">
                <TrafficChart points={data.timeline} showDrops={windowedDrops} />
              </div>
            </section>

            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">应用协议流量分布</h2>
                {onFilterProtocol && <span className="text-3">点击协议下钻检索</span>}
              </div>
              <div className="panel-body">
                {data.protocols.length === 0 ? (
                  <div className="empty-inline">该时间窗无流量记录</div>
                ) : (
                  <div className="proto-bars">
                    {data.protocols.slice(0, 7).map((p) => {
                      const realPct =
                        totalProtoBytes > 0 ? (p.bytes / totalProtoBytes) * 100 : 0;
                      const barPct = realPct > 0 ? Math.max(2, realPct) : 0;
                      return (
                        <button
                          key={p.protocol}
                          type="button"
                          className="proto-row"
                          disabled={!onFilterProtocol}
                          onClick={() => onFilterProtocol?.(p.protocol)}
                        >
                          <div className="proto-row-top">
                            <span>
                              <strong className="mono">{p.protocol.toUpperCase()}</strong>
                              <span className="text-3" style={{ marginLeft: 8 }}>
                                {formatNumber(p.flows)} 流
                              </span>
                            </span>
                            <span className="mono text-2">
                              {formatBytes(p.bytes)} ({realPct < 0.1 && realPct > 0 ? '<0.1' : realPct.toFixed(1)}%)
                            </span>
                          </div>
                          <div className="proto-track">
                            <div className="proto-fill" style={{ width: `${barPct}%` }} />
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </section>
          </div>

          <div className="grid-half">
            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">最新告警</h2>
                <button type="button" className="btn-ghost-xs" onClick={onGoAlerts}>
                  全部告警 ({data.metrics.alerts_total})
                </button>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>等级</th>
                      {manager && <th>探针</th>}
                      <th>签名</th>
                      <th>端点</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recent_alerts.length === 0 ? (
                      <tr>
                        <td colSpan={manager ? 4 : 3} className="empty-inline">
                          暂无告警
                        </td>
                      </tr>
                    ) : (
                      data.recent_alerts.map((al) => (
                        <tr
                          key={`${al.probe}/${al.id}`}
                          className={onOpenFlow ? 'clickable' : ''}
                          onClick={() => onOpenFlow?.(al.community_id, al.probe)}
                        >
                          <td>
                            <span className={`badge badge-${al.severity}`}>
                              {severityLabel(al.severity)}
                            </span>
                          </td>
                          {manager && <td className="mono">{al.probe}</td>}
                          <td style={{ maxWidth: 280 }}>
                            <div
                              style={{
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                              title={al.signature}
                            >
                              {al.signature}
                            </div>
                            <div className="text-3 mono" style={{ fontSize: 11 }}>
                              {formatTimeNs(al.ts_ns).replace(' UTC', '')} · {al.category} · {al.source}
                            </div>
                          </td>
                          <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                            {al.src_ip} → {al.dst_ip}:{al.dst_port}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">Top 流量会话</h2>
                <span className="text-3">按总字节数排序</span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>协议</th>
                      {manager && <th>探针</th>}
                      <th>会话端点</th>
                      <th>流量</th>
                      {onOpenFlow && <th>PCAP</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_flows.length === 0 ? (
                      <tr>
                        <td colSpan={3 + (manager ? 1 : 0) + (onOpenFlow ? 1 : 0)} className="empty-inline">
                          暂无会话
                        </td>
                      </tr>
                    ) : (
                      data.top_flows.map((fl) => (
                        <tr
                          key={`${fl.probe}/${fl.community_id}/${fl.first_seen_ns}`}
                          className={onOpenFlow ? 'clickable' : ''}
                          onClick={() => onOpenFlow?.(fl.community_id, fl.probe)}
                        >
                          <td>
                            <span className="badge badge-proto">
                              {fl.application_protocol || fl.transport}
                            </span>
                          </td>
                          {manager && <td className="mono">{fl.probe}</td>}
                          <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                            {fl.src_ip}:{fl.src_port} → {fl.dst_ip}:{fl.dst_port}
                          </td>
                          <td className="mono">
                            <div>{formatBytes(fl.total_bytes)}</div>
                            <div className="text-3" style={{ fontSize: 11 }}>
                              {formatNumber(fl.total_packets)} pkts
                            </div>
                          </td>
                          {onOpenFlow && (
                            <td>
                              <a
                                href={buildPCAPUrl(fl.community_id, fl.first_seen_ns, fl.last_seen_ns, fl.vlan ?? 0, fl.probe)}
                                className="btn-icon"
                                title="下载 PCAP"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <IconDownload size={14} />
                              </a>
                            </td>
                          )}
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        </>
      )}
    </>
  );
};
