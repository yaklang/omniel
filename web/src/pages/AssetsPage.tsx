import React, { useCallback, useEffect, useState } from 'react';
import { getJSON } from '../api';
import { IconSearch } from '../components/Icons';
import { formatBytes, formatNumber, formatTimeNs } from '../format';

// Served by internal/asset (GET /api/v1/assets, /api/v1/assets/detail).
export interface AssetService {
  transport: string;
  port: number;
  protocols: string[];
  software: string[];
  first_seen_ns: number;
  last_seen_ns: number;
  flows: number;
}

export interface Asset {
  probe?: string;
  ip: string;
  hostnames: string[];
  macs: string[];
  os: string;
  os_hints: string[];
  ics: string[];
  vlans: number[];
  first_seen_ns: number;
  last_seen_ns: number;
  flows: number;
  packets_out: number;
  packets_in: number;
  bytes_out: number;
  bytes_in: number;
  services: AssetService[];
  os_source: string;
  domains: string[];
  device: Record<string, string>;
  claims: AssetClaim[];
  subdevices: AssetSubDevice[]; // the first of subdevices_total
  subdevices_total: number;
}

// A device behind a router (BACnet MS/TP behind a BACnet/IP router), told
// apart by its network number and the MAC on that network.
export interface AssetSubDevice {
  network: number;
  mac: string;
  first_seen_ns: number;
  last_seen_ns: number;
  device: Record<string, string>;
  claims: AssetClaim[];
}

// A conclusion and the protocol field it rests on (internal/asset Claim).
export interface AssetClaim {
  attribute: string;
  value: string;
  source: string;
  evidence: string;
}

const CLAIM_LABELS: Record<string, string> = {
  os: '操作系统',
  hostname: '主机名',
  domain: '域',
  dhcp_fingerprint: 'DHCP 指纹',
  vendor: '厂商',
  model: '型号',
  firmware: '固件',
  software: '应用软件',
  serial: '序列号',
  device_name: '设备名',
  device_type: '设备类型',
  device_id: '设备实例',
  product_code: '产品代码',
  location: '位置',
};

function deviceLabel(d: Record<string, string>): string {
  return [d.vendor, d.model, d.firmware].filter(Boolean).join(' · ');
}

interface AssetPage {
  items: Asset[];
  total: number;
  page: number;
  page_size: number;
}

export const IconAssets: React.FC<{ size?: number }> = ({ size = 16 }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth={1.8}
    strokeLinecap="round"
    strokeLinejoin="round"
  >
    <rect x="3" y="4" width="18" height="12" rx="2" />
    <path d="M8 20h8M12 16v4" />
  </svg>
);

const PAGE_SIZE = 25;

function serviceLabel(s: AssetService): string {
  const proto = s.protocols.join(',');
  return `${s.transport}/${s.port}${proto ? ` ${proto}` : ''}`;
}

export const AssetsPage: React.FC<{ manager: boolean }> = ({ manager }) => {
  const [probe, setProbe] = useState('');
  const [net, setNet] = useState('');
  const [service, setService] = useState('');
  const [ics, setIcs] = useState(false);
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState({ probe: '', net: '', service: '', q: '' });

  const [data, setData] = useState<AssetPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [opened, setOpened] = useState<{ ip: string; probe?: string } | null>(null);
  const [selected, setSelected] = useState<Asset | null>(null);

  const load = useCallback(
    (signal?: AbortSignal) => {
      setLoading(true);
      setErr(null);
      const sp = new URLSearchParams();
      if (filter.probe) sp.set('probe', filter.probe);
      if (filter.net) sp.set('net', filter.net);
      if (filter.service) sp.set('service', filter.service);
      if (filter.q) sp.set('q', filter.q);
      if (ics) sp.set('ics', '1');
      sp.set('page', String(page));
      sp.set('page_size', String(PAGE_SIZE));
      getJSON<AssetPage>(`/api/v1/assets?${sp}`, signal)
        .then(setData)
        .catch((e: Error) => {
          if (e.name !== 'AbortError') setErr(e.message);
        })
        .finally(() => setLoading(false));
    },
    [filter, ics, page],
  );

  useEffect(() => {
    const ac = new AbortController();
    load(ac.signal);
    return () => ac.abort();
  }, [load]);

  // Only the row opened last may fill the detail view.
  useEffect(() => {
    if (!opened) return;
    setErr(null);
    const ac = new AbortController();
    const sp = new URLSearchParams({ ip: opened.ip });
    if (opened.probe) sp.set('probe', opened.probe);
    getJSON<Asset>(`/api/v1/assets/detail?${sp}`, ac.signal)
      .then((a) => {
        if (ac.signal.aborted) return;
        setSelected(a);
        window.scrollTo(0, 0);
      })
      .catch((e: Error) => {
        if (!ac.signal.aborted) setErr(e.message);
      });
    return () => ac.abort();
  }, [opened]);

  const closeDetail = () => {
    setOpened(null);
    setSelected(null);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setFilter({ probe: probe.trim(), net: net.trim(), service: service.trim(), q: q.trim() });
  };

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">资产清单</h1>
          <p className="page-sub">
            从流量被动识别的主机：MAC、主机名、操作系统线索、开放服务、工控设备角色与身份
          </p>
        </div>
      </div>

      {selected && <AssetDetail asset={selected} onClose={closeDetail} />}

      <form className="filter-bar" onSubmit={handleSubmit}>
        {manager && (
          <input
            className="input input-md mono"
            placeholder="探针名称（精确匹配）"
            aria-label="探针名称"
            value={probe}
            onChange={(e) => setProbe(e.target.value)}
          />
        )}
        <input
          className="input input-md mono"
          placeholder="网段，如 10.0.0.0/8"
          value={net}
          onChange={(e) => setNet(e.target.value)}
        />
        <input
          className="input input-md mono"
          placeholder="服务：端口或协议"
          value={service}
          onChange={(e) => setService(e.target.value)}
        />
        <input
          className="input input-lg"
          placeholder="搜索 IP、主机名、MAC 或设备信息"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
          <input
            type="checkbox"
            checked={ics}
            onChange={(e) => {
              setIcs(e.target.checked);
              setPage(1);
            }}
          />
          仅工控
        </label>
        <button type="submit" className="btn btn-primary" disabled={loading}>
          <IconSearch size={14} />
          <span>筛选</span>
        </button>
        <button
          type="button"
          className="btn"
          onClick={() => {
            setProbe('');
            setNet('');
            setService('');
            setQ('');
            setIcs(false);
            setPage(1);
            setFilter({ probe: '', net: '', service: '', q: '' });
          }}
        >
          重置
        </button>
      </form>

      {err && <div className="error-banner">加载资产失败：{err}</div>}

      <section className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                {manager && <th>探针</th>}
                <th>IP</th>
                <th>主机名 / MAC</th>
                <th>操作系统</th>
                <th>开放服务</th>
                <th>工控</th>
                <th>最后出现 (UTC)</th>
                <th>会话 / 流量</th>
              </tr>
            </thead>
            <tbody>
              {!data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={manager ? 8 : 7} className="empty-inline">
                    {loading ? '正在加载资产…' : '暂无匹配资产'}
                  </td>
                </tr>
              ) : (
                data.items.map((a) => (
                  <tr key={`${a.probe}/${a.ip}`} className="clickable" onClick={() => setOpened({ ip: a.ip, probe: a.probe })}>
                    {manager && <td className="mono">{a.probe}</td>}
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {a.ip}
                    </td>
                    <td>
                      <div style={{ fontWeight: 500 }}>{a.hostnames.join(', ') || '—'}</div>
                      <div className="mono text-muted" style={{ fontSize: 11 }}>
                        {a.macs.join(', ')}
                      </div>
                    </td>
                    <td title={a.os_source}>{a.os || <span className="text-muted">—</span>}</td>
                    <td>
                      <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        {a.services.slice(0, 6).map((s) => (
                          <span key={`${s.transport}/${s.port}`} className="badge badge-trans">
                            {serviceLabel(s)}
                          </span>
                        ))}
                        {a.services.length > 6 && (
                          <span className="text-muted">+{a.services.length - 6}</span>
                        )}
                      </div>
                    </td>
                    <td>
                      {deviceLabel(a.device) && (
                        <div style={{ fontSize: 12, marginBottom: 2 }}>{deviceLabel(a.device)}</div>
                      )}
                      {a.ics.length > 0 ? (
                        <span className="badge badge-proto" title={a.ics.join('\n')}>
                          {a.ics[0]}
                          {a.ics.length > 1 ? ` +${a.ics.length - 1}` : ''}
                        </span>
                      ) : (
                        <span className="text-muted">—</span>
                      )}
                      {a.subdevices.length > 0 && (
                        <div className="text-muted" style={{ fontSize: 11, marginTop: 2 }}>
                          路由后 {a.subdevices_total} 台设备
                        </div>
                      )}
                    </td>
                    <td className="mono text-dim" style={{ whiteSpace: 'nowrap' }}>
                      {formatTimeNs(a.last_seen_ns, true).replace(' UTC', '')}
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {formatNumber(a.flows)} · {formatBytes(a.bytes_out + a.bytes_in)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="pager">
          <span>
            共 <strong className="mono">{data?.total ?? 0}</strong> 个资产 · 第{' '}
            <strong className="mono">{page}</strong> / {totalPages} 页
          </span>
          <div className="pager-controls">
            <button type="button" className="btn" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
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

const AssetDetail: React.FC<{ asset: Asset; onClose: () => void }> = ({ asset: a, onClose }) => (
  <section className="detail-hero" style={{ marginBottom: 12 }}>
    <div className="detail-tuple">
      <div className="tuple-flow mono">
        <span>{a.ip}</span>
        {a.probe && <span className="badge badge-trans">来源探针 {a.probe}</span>}
        {a.hostnames.map((h) => (
          <span key={h} className="badge badge-proto">
            {h}
          </span>
        ))}
        {a.vlans.map((v) => (
          <span key={v} className="badge badge-trans">
            VLAN {v}
          </span>
        ))}
      </div>
      <button type="button" className="btn" onClick={onClose}>
        关闭
      </button>
    </div>

    <div className="meta-grid">
      <div className="meta-cell">
        <span className="meta-k">首次出现 (UTC)</span>
        <span className="meta-v mono">{formatTimeNs(a.first_seen_ns, true)}</span>
      </div>
      <div className="meta-cell">
        <span className="meta-k">最后出现 (UTC)</span>
        <span className="meta-v mono">{formatTimeNs(a.last_seen_ns, true)}</span>
      </div>
      <div className="meta-cell">
        <span className="meta-k">MAC</span>
        <span className="meta-v mono">{a.macs.join(', ') || '—'}</span>
      </div>
      <div className="meta-cell">
        <span className="meta-k">操作系统</span>
        <span className="meta-v">{a.os || '—'}</span>
        {a.os_source && <span className="mono text-muted" style={{ fontSize: 11 }}>依据 {a.os_source}</span>}
      </div>
      {a.domains.length > 0 && (
        <div className="meta-cell">
          <span className="meta-k">域</span>
          <span className="meta-v mono">{a.domains.join(', ')}</span>
        </div>
      )}
      <div className="meta-cell">
        <span className="meta-k">会话 / 发送 / 接收</span>
        <span className="meta-v mono">
          {formatNumber(a.flows)} · ↑{formatBytes(a.bytes_out)} ({formatNumber(a.packets_out)} pkts) · ↓
          {formatBytes(a.bytes_in)} ({formatNumber(a.packets_in)} pkts)
        </span>
      </div>
    </div>

    {(a.os_hints.length > 0 || a.ics.length > 0) && (
      <div className="kv-inline">
        {a.ics.map((x) => (
          <span key={x} className="kv-tag">
            工控: {x}
          </span>
        ))}
        {a.os_hints.map((x) => (
          <span key={x} className="kv-tag">
            {x}
          </span>
        ))}
      </div>
    )}

    {a.claims.length > 0 && (
      <div className="table-wrap" style={{ marginTop: 12 }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>身份结论</th>
              <th>值</th>
              <th>来源（协议 字段）</th>
              <th>观测值</th>
            </tr>
          </thead>
          <tbody>
            {a.claims.map((c) => (
              <tr key={`${c.attribute}|${c.source}|${c.value}`}>
                <td>{CLAIM_LABELS[c.attribute] || c.attribute}</td>
                <td className="mono">{c.value}</td>
                <td className="mono text-dim">{c.source}</td>
                <td className="mono text-dim">{c.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )}

    {a.subdevices.length > 0 && (
      <div className="table-wrap" style={{ marginTop: 12 }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>路由器后面的设备（网络 / MAC）</th>
              <th>设备实例</th>
              <th>厂商</th>
              <th>型号</th>
              <th>固件</th>
              <th>设备名</th>
              <th>最后出现 (UTC)</th>
            </tr>
          </thead>
          <tbody>
            {a.subdevices.map((d) => (
              <tr key={`${d.network}/${d.mac}`}>
                <td className="mono">
                  {d.network} / {d.mac}
                </td>
                <td className="mono">{d.device.device_id || '—'}</td>
                <td>{d.device.vendor || '—'}</td>
                <td>{d.device.model || '—'}</td>
                <td className="mono">{d.device.firmware || '—'}</td>
                <td>{d.device.device_name || '—'}</td>
                <td className="mono text-dim" style={{ whiteSpace: 'nowrap' }}>
                  {formatTimeNs(d.last_seen_ns, true).replace(' UTC', '')}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {a.subdevices_total > a.subdevices.length && (
          <div className="text-muted" style={{ fontSize: 12, marginTop: 4 }}>
            共 {a.subdevices_total} 台设备，仅显示前 {a.subdevices.length} 台
          </div>
        )}
      </div>
    )}

    <div className="table-wrap" style={{ marginTop: 12 }}>
      <table className="data-table">
        <thead>
          <tr>
            <th>服务</th>
            <th>协议</th>
            <th>软件版本</th>
            <th>会话数</th>
            <th>首次 / 最后出现 (UTC)</th>
          </tr>
        </thead>
        <tbody>
          {a.services.length === 0 ? (
            <tr>
              <td colSpan={5} className="empty-inline">
                未观察到该主机对外提供服务
              </td>
            </tr>
          ) : (
            a.services.map((s) => (
              <tr key={`${s.transport}/${s.port}`}>
                <td className="mono">
                  {s.transport}/{s.port}
                </td>
                <td>{s.protocols.join(', ') || '—'}</td>
                <td className="mono">{s.software.join(' | ') || '—'}</td>
                <td className="mono">{formatNumber(s.flows)}</td>
                <td className="mono text-dim" style={{ whiteSpace: 'nowrap' }}>
                  {formatTimeNs(s.first_seen_ns, true).replace(' UTC', '')} /{' '}
                  {formatTimeNs(s.last_seen_ns, true).replace(' UTC', '')}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  </section>
);
