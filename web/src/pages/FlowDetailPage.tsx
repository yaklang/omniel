import React, { useEffect, useState } from 'react';
import { buildPCAPUrl, fetchFlowDetail } from '../api';
import { IconArrowLeft, IconCheck, IconCopy, IconDownload } from '../components/Icons';
import { ProtocolTree } from '../components/ProtocolTree';
import {
  formatBytes,
  formatDurationNs,
  formatNumber,
  formatTCPFlags,
  formatTimeNs,
  severityLabel,
} from '../format';
import type { FlowDetail } from '../types';

// Notes that a list holds only the latest entries of total.
const latestOnly = (shown: number, total: number) => (shown < total ? ` · 仅显示最新 ${shown} 条` : '');

interface FlowDetailPageProps {
  communityId: string;
  probe?: string;
  onBack: () => void;
}

export const FlowDetailPage: React.FC<FlowDetailPageProps> = ({ communityId, probe, onBack }) => {
  const [detail, setDetail] = useState<FlowDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const ac = new AbortController();
    setLoading(true);
    setErr(null);
    fetchFlowDetail(communityId, probe, ac.signal)
      .then((res) => setDetail(res))
      .catch((e: Error) => {
        if (e.name !== 'AbortError') setErr(e.message);
      })
      .finally(() => setLoading(false));
    return () => ac.abort();
  }, [communityId, probe]);

  const handleCopyCid = () => {
    navigator.clipboard?.writeText(communityId);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  if (loading) {
    return <div className="empty-inline">正在加载会话详情…</div>;
  }

  if (err || !detail) {
    return (
      <>
        <div>
          <button type="button" className="btn" onClick={onBack}>
            <IconArrowLeft size={14} />
            <span>返回会话列表</span>
          </button>
        </div>
        <div className="error-banner">加载会话详情失败：{err ?? '未找到会话'}</div>
      </>
    );
  }

  const { flow, protocols, protocols_total: protocolsTotal, alerts } = detail;
  const c2sPct = flow.total_bytes > 0 ? (flow.bytes_c2s / flow.total_bytes) * 100 : 50;
  const flagsC2S = formatTCPFlags(flow.tcp_flags_c2s);
  const flagsS2C = formatTCPFlags(flow.tcp_flags_s2c);

  return (
    <>
      <div className="page-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <button type="button" className="btn" onClick={onBack}>
            <IconArrowLeft size={14} />
            <span>返回</span>
          </button>
          <div>
            <h1 className="page-title">会话详情</h1>
            <p className="page-sub mono">{flow.community_id}</p>
          </div>
        </div>
        <div className="head-actions">
          <button type="button" className="btn" onClick={handleCopyCid}>
            {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
            <span>{copied ? '已复制 Community ID' : '复制 Community ID'}</span>
          </button>
          <a
            href={buildPCAPUrl(flow.community_id, flow.first_seen_ns, flow.last_seen_ns, flow.vlan ?? 0, flow.probe)}
            className="btn btn-primary"
          >
            <IconDownload size={15} />
            <span>一键下载 PCAP</span>
          </a>
        </div>
      </div>

      <section className="detail-hero">
        <div className="detail-tuple">
          <div className="tuple-flow mono">
            {flow.probe && <span className="badge badge-trans">探针 {flow.probe}</span>}
            <span className="badge badge-proto">{flow.application_protocol || flow.transport}</span>
            <span className="badge badge-trans">{flow.transport}</span>
            <span>
              {flow.src_ip}
              {flow.src_port ? `:${flow.src_port}` : ''}
            </span>
            <span className="text-teal">──►</span>
            <span>
              {flow.dst_ip}
              {flow.dst_port ? `:${flow.dst_port}` : ''}
            </span>
            {flow.vlan ? <span className="badge badge-trans">VLAN {flow.vlan}</span> : null}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {flow.close_reason && (
              <span className="badge badge-trans">关闭原因: {flow.close_reason}</span>
            )}
            {alerts.length > 0 && (
              <span className="badge badge-critical">{flow.alert_count} 条关联告警</span>
            )}
          </div>
        </div>

        <div className="meta-grid">
          <div className="meta-cell">
            <span className="meta-k">首次报文 (UTC)</span>
            <span className="meta-v mono">{formatTimeNs(flow.first_seen_ns, true)}</span>
          </div>
          <div className="meta-cell">
            <span className="meta-k">末次报文 (UTC)</span>
            <span className="meta-v mono">{formatTimeNs(flow.last_seen_ns, true)}</span>
          </div>
          <div className="meta-cell">
            <span className="meta-k">持续时长</span>
            <span className="meta-v mono">{formatDurationNs(flow.duration_ns)}</span>
          </div>
          <div className="meta-cell">
            <span className="meta-k">双向流量 (C2S / S2C)</span>
            <span className="meta-v mono">
              ↑{formatBytes(flow.bytes_c2s)} ({formatNumber(flow.packets_c2s)} pkts) · ↓
              {formatBytes(flow.bytes_s2c)} ({formatNumber(flow.packets_s2c)} pkts)
            </span>
            <div className="dir-bar" title={`C2S ${c2sPct.toFixed(1)}% / S2C ${(100 - c2sPct).toFixed(1)}%`}>
              <div className="dir-c2s" style={{ width: `${c2sPct}%` }} />
              <div className="dir-s2c" style={{ width: `${100 - c2sPct}%` }} />
            </div>
          </div>
          <div className="meta-cell">
            <span className="meta-k">TCP 标志位</span>
            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 2 }}>
              {flagsC2S.length === 0 && flagsS2C.length === 0 ? (
                <span className="text-muted">—</span>
              ) : (
                Array.from(new Set([...flagsC2S, ...flagsS2C])).map((f) => (
                  <span key={f} className="badge-flag">
                    {f}
                  </span>
                ))
              )}
            </div>
          </div>
        </div>
      </section>

      {alerts.length > 0 && (
        <section className="panel">
          <div className="panel-head">
            <h2 className="panel-title">关联威胁告警 ({flow.alert_count})</h2>
            <span className="text-muted">通过 Community ID v1 关联{latestOnly(alerts.length, flow.alert_count)}</span>
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {alerts.map((al) => (
              <div key={al.id} className="event-card">
                <div className="event-card-head">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className={`badge badge-${al.severity}`}>
                      {severityLabel(al.severity)}
                    </span>
                    <strong>{al.signature}</strong>
                  </div>
                  <span className="mono text-muted">
                    SID {al.signature_id} · {al.source} · {formatTimeNs(al.ts_ns)}
                  </span>
                </div>
                {al.detail && (
                  <div className="event-card-body">
                    <div className="kv-inline">
                      <span className="kv-tag">category={al.category}</span>
                      <span className="kv-tag">{al.detail}</span>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="panel">
        <div className="panel-head">
          <h2 className="panel-title">协议解析字段树 ({protocolsTotal} 条事件)</h2>
          <span className="text-muted">shark 协议解析结构 · 支持字段搜索与 JSON 切换{latestOnly(protocols.length, protocolsTotal)}</span>
        </div>
        <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {protocols.length === 0 ? (
            <div className="empty-inline">该会话暂无应用层协议解析记录</div>
          ) : (
            protocols.map((pl) => (
              <div key={pl.id} className="event-card">
                <div className="event-card-head">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    {flow.probe && <span className="badge badge-trans">探针 {flow.probe}</span>}
            <span className="badge badge-proto">{pl.protocol}</span>
                    <span className="mono">{pl.summary}</span>
                  </div>
                  <span className="mono text-muted">
                    {pl.id} · {formatTimeNs(pl.ts_ns)}
                  </span>
                </div>
                <div className="event-card-body">
                  <ProtocolTree fields={pl.fields} defaultExpandDepth={3} />
                </div>
              </div>
            ))
          )}
        </div>
      </section>
    </>
  );
};
