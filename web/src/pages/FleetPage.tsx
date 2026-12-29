import React, { useCallback, useEffect, useRef, useState } from 'react';
import { confirmDanger } from '../components/Confirm';
import { IconRefresh } from '../components/Icons';
import { formatBps, formatBytes, formatNumber, formatPps } from '../format';
import {
  deleteProbe,
  fleetInfo,
  getProbe,
  getRevision,
  getScope,
  listProbes,
  putScope,
  type FleetInfo,
  type Probe,
  type ScopeView,
} from '../fleet';

const STATUS_LABEL: Record<Probe['status'], [string, string]> = {
  online: ['在线', 'badge-low'],
  offline: ['离线', 'badge-high'],
  never: ['未上报', 'badge-medium'],
};

function formatTime(iso?: string): string {
  if (!iso) return '—';
  return iso.replace('T', ' ').replace(/\.\d+/, '').replace('Z', ' UTC');
}

function configState(p: Probe): React.ReactNode {
  const c = p.heartbeat?.config;
  if (!c) return <span className="text-3">—</span>;
  return (
    <>
      <div className="mono">
        v{c.version} / v{p.desired_version}
      </div>
      {c.error && <div className="text-danger" style={{ fontSize: 11 }}>{c.error}</div>}
      {!!c.pending_restart?.length && (
        <div className="text-warn" style={{ fontSize: 11 }}>
          需重启：{c.pending_restart.join(', ')}
        </div>
      )}
    </>
  );
}

const ProbeDetail: React.FC<{ probe: Probe }> = ({ probe }) => {
  const hb = probe.heartbeat;
  if (!hb) return <div className="empty-inline">探针自管理端启动以来尚未上报心跳</div>;
  return (
    <div style={{ padding: '4px 0 8px' }}>
      <div className="meta-grid">
        <div className="meta-cell">
          <div className="meta-k">主机 / 版本</div>
          <div className="meta-v mono">
            {hb.hostname} · {hb.version}
          </div>
        </div>
        <div className="meta-cell">
          <div className="meta-k">启动 / 地址</div>
          <div className="meta-v mono">
            {formatTime(hb.started_at)} · {probe.remote_addr}
          </div>
        </div>
        <div className="meta-cell">
          <div className="meta-k">PCAP 磁盘 {hb.disk.path}</div>
          <div className="meta-v mono">
            空闲 {formatBytes(hb.disk.free_bytes)} / {formatBytes(hb.disk.total_bytes)} · 上限{' '}
            {formatBytes(hb.disk.max_bytes)}
          </div>
        </div>
        <div className="meta-cell">
          <div className="meta-k">ClickHouse {hb.clickhouse.database}</div>
          <div className={`meta-v mono ${hb.clickhouse.ok ? '' : 'text-danger'}`}>
            {hb.clickhouse.ok ? '正常' : hb.clickhouse.error} · 写入 {formatNumber(hb.clickhouse.rows)} · 丢弃{' '}
            {formatNumber(hb.clickhouse.dropped_rows)} · 失败 {formatNumber(hb.clickhouse.failed_rows)}
          </div>
        </div>
        <div className="meta-cell">
          <div className="meta-k">证书到期</div>
          <div className="meta-v mono">{formatTime(probe.cert_expires)}</div>
        </div>
      </div>
      <table className="data-table" style={{ marginTop: 8 }}>
        <thead>
          <tr>
            <th>核</th>
            <th>pps</th>
            <th>负载</th>
            <th>包</th>
            <th>丢包</th>
            <th>事件</th>
            <th>流</th>
            <th>解析/写入错误</th>
          </tr>
        </thead>
        <tbody>
          {(hb.cores ?? []).map((c) => (
            <tr key={c.core}>
              <td className="mono">{c.core}</td>
              <td className="mono">{formatPps(c.pps)}</td>
              <td className="mono">{(c.load * 100).toFixed(0)}%</td>
              <td className="mono">{formatNumber(c.packets)}</td>
              <td className={`mono ${c.drops ? 'text-danger' : ''}`}>{formatNumber(c.drops)}</td>
              <td className="mono">{formatNumber(c.events)}</td>
              <td className="mono">{formatNumber(c.flows)}</td>
              <td className="mono">
                {c.feed_errors} / {c.sink_errors}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};

const ConfigEditor: React.FC<{ probes: Probe[]; scope: string; onScope: (s: string) => void }> = ({
  probes,
  scope,
  onScope,
}) => {
  const [view, setView] = useState<ScopeView | null>(null);
  const [yaml, setYaml] = useState('');
  const [note, setNote] = useState('');
  const [effective, setEffective] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const [busy, setBusy] = useState(true);
  const locked = busy || !view;

  // The running task. Only one runs at a time, and the editor stays locked until
  // it settles, so a response never replaces newer input.
  const active = useRef<object | null>(null);

  // A task awaits its requests through live, which stops it once it is no longer
  // the running one.
  const run = useCallback((task: (live: <T>(request: Promise<T>) => Promise<T>) => Promise<void>) => {
    if (active.current) return;
    const self = {};
    active.current = self;
    setBusy(true);
    setErr(null);
    setMsg(null);
    task(async (request) => {
      const result = await request;
      if (active.current !== self) throw new Error('superseded');
      return result;
    })
      .catch((e: Error) => {
        if (active.current === self) setErr(e.message);
      })
      .finally(() => {
        if (active.current !== self) return;
        active.current = null;
        setBusy(false);
      });
  }, []);

  const fetchScope = useCallback(
    () =>
      Promise.all([
        getScope(scope),
        scope === 'global'
          ? null
          : getProbe(scope)
              .then((p) => (p.config ? `# version ${p.config.version}\n${p.config.yaml}` : ''))
              .catch(() => null),
      ]),
    [scope],
  );

  const load = useCallback(
    () =>
      run(async (live) => {
        const [v, eff] = await live(fetchScope());
        setView(v);
        setEffective(eff);
        setYaml(v.current.yaml ?? '');
      }),
    [run, fetchScope],
  );

  useEffect(() => {
    load();
    return () => {
      active.current = null;
    };
  }, [load]);

  const save = () =>
    run(async (live) => {
      const r = await live(putScope(scope, yaml, note));
      setMsg(`已保存为版本 ${r.revision}，探针在下一次心跳时拉取`);
      setNote('');
      const [v, eff] = await live(fetchScope());
      setView(v);
      setEffective(eff);
    });

  const openRevision = (rev: number) =>
    run(async (live) => {
      const r = await live(getRevision(scope, rev));
      setYaml(r.yaml ?? '');
      setMsg(`已载入版本 ${rev}，保存即回滚为新版本`);
    });

  return (
    <section className="panel">
      <div className="panel-head">
        <div className="panel-title">配置下发</div>
        <select className="select" value={scope} onChange={(e) => onScope(e.target.value)}>
          <option value="global">全局（所有探针）</option>
          {probes.map((p) => (
            <option key={p.name} value={p.name}>
              探针 {p.name}（覆盖全局）
            </option>
          ))}
        </select>
      </div>
      <div className="panel-body">
        <p className="text-3" style={{ fontSize: 12, marginTop: 0 }}>
          omniel.yaml 语法，叠加在探针本地配置之上。capture.bpf、detect.rules、log.level 热加载，其余键提示需重启；
          clickhouse.database 由管理端分配，manager 段只能在探针本地配置。
        </p>
        {err && <div className="error-banner">{err}</div>}
        {!busy && !view && (
          <button type="button" className="btn" style={{ marginBottom: 8 }} onClick={load}>
            重试
          </button>
        )}
        {msg && <div className="text-teal" style={{ marginBottom: 8 }}>{msg}</div>}
        <div style={{ display: 'grid', gridTemplateColumns: effective === null ? '1fr 260px' : '1fr 1fr 260px', gap: 12 }}>
          <div>
            <textarea
              className="input mono"
              style={{ width: '100%', minHeight: 280, resize: 'vertical', fontSize: 12 }}
              spellCheck={false}
              readOnly={locked}
              value={yaml}
              onChange={(e) => setYaml(e.target.value)}
              placeholder={'capture:\n  bpf: not port 22\ndetect:\n  rules: true'}
            />
            <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
              <input
                className="input input-lg"
                placeholder="变更说明"
                readOnly={locked}
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
              <button type="button" className="btn btn-primary" disabled={locked} onClick={save}>
                保存新版本
              </button>
            </div>
          </div>
          {effective !== null && (
            <div>
              <div className="meta-k">生效配置（全局 + 探针覆盖 + 分配的库）</div>
              <pre className="pt-raw" style={{ minHeight: 280, margin: 0 }}>{effective}</pre>
            </div>
          )}
          <div>
            <div className="meta-k">历史版本</div>
            <table className="data-table">
              <tbody>
                {(view?.history ?? []).map((h) => (
                  <tr key={h.revision} className="clickable" onClick={() => locked || openRevision(h.revision)}>
                    <td className="mono">v{h.revision}</td>
                    <td>
                      <div style={{ fontSize: 11 }} className="text-3">
                        {formatTime(h.at)}
                      </div>
                      <div>{h.note}</div>
                    </td>
                  </tr>
                ))}
                {view && view.history.length === 0 && (
                  <tr>
                    <td className="empty-inline">尚无版本</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
};

export const FleetPage: React.FC = () => {
  const [info, setInfo] = useState<FleetInfo | null>(null);
  const [probes, setProbes] = useState<Probe[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [scope, setScope] = useState('global');
  const [err, setErr] = useState<string | null>(null);

  const refresh = useCallback(() => {
    listProbes()
      .then((p) => {
        setProbes(p);
        setErr(null);
      })
      .catch((e: Error) => setErr(e.message));
  }, []);

  useEffect(() => {
    fleetInfo().then(setInfo).catch(() => undefined);
    refresh();
    const t = window.setInterval(refresh, 5000);
    return () => window.clearInterval(t);
  }, [refresh]);

  const remove = async (name: string) => {
    const body = '证书立即作废，配置覆盖一并删除；ClickHouse 数据与本地 PCAP 保留。';
    if (!(await confirmDanger({ title: `删除探针 ${name}？`, body, confirm: '删除' }))) return;
    deleteProbe(name)
      .then(() => {
        if (scope === name) setScope('global');
        refresh();
      })
      .catch((e: Error) => setErr(e.message));
  };

  const online = probes.filter((p) => p.status === 'online');
  const enrollSnippet = info
    ? `manager:\n  url: https://${info.tls_names[0] ?? 'manager'}:${info.agent_listen.split(':').pop()}\n  token: <注册令牌>\n  ca_sha256: ${info.ca_sha256}`
    : '';

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">探针管理</h1>
          <p className="page-sub">
            注册令牌 + CA 指纹接入、mTLS 心跳；配置版本化下发；会话、日志与告警跨探针检索，PCAP 从所在探针回溯
          </p>
        </div>
        <div className="head-actions">
          <button type="button" className="btn" onClick={refresh}>
            <IconRefresh size={14} />
            <span>刷新</span>
          </button>
        </div>
      </div>

      {err && <div className="error-banner">加载探针失败：{err}</div>}

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">在线探针</div>
          <div className="kpi-value mono">
            {online.length} / {probes.length}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">合计吞吐</div>
          <div className="kpi-value mono">{formatBps(online.reduce((s, p) => s + (p.heartbeat?.bps ?? 0), 0))}</div>
          <div className="kpi-sub mono">{formatPps(online.reduce((s, p) => s + (p.heartbeat?.pps ?? 0), 0))}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">联邦库</div>
          <div className="kpi-value mono" style={{ fontSize: 16 }}>{info?.database ?? '—'}</div>
          <div className="kpi-sub mono">探针库 {info?.probe_prefix ?? ''}&lt;名称&gt;</div>
        </div>
      </div>

      <section className="panel">
        <div className="panel-head">
          <div className="panel-title">探针</div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>名称</th>
                <th>状态</th>
                <th>网卡</th>
                <th>吞吐</th>
                <th>丢包率</th>
                <th>PCAP 磁盘空闲</th>
                <th>ClickHouse</th>
                <th>配置版本</th>
                <th>最后心跳</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {probes.length === 0 && (
                <tr>
                  <td colSpan={10} className="empty-inline">
                    尚无探针。在探针的 omniel.yaml 中加入下方 manager 段后启动即可注册。
                  </td>
                </tr>
              )}
              {probes.map((p) => {
                const hb = p.heartbeat;
                const [label, cls] = STATUS_LABEL[p.status];
                return (
                  <React.Fragment key={p.name}>
                    <tr className="clickable" onClick={() => setOpen(open === p.name ? null : p.name)}>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {p.name}
                      </td>
                      <td>
                        <span className={`badge ${cls}`}>{label}</span>
                      </td>
                      <td className="mono">{hb?.interface ?? '—'}</td>
                      <td className="mono">
                        {hb ? `${formatBps(hb.bps)} · ${formatPps(hb.pps)}` : '—'}
                      </td>
                      <td className={`mono ${hb && hb.drop_rate > 0 ? 'text-danger' : ''}`}>
                        {hb ? `${(hb.drop_rate * 100).toFixed(2)}%` : '—'}
                      </td>
                      <td className="mono">{hb ? formatBytes(hb.disk.free_bytes) : '—'}</td>
                      <td className={hb && !hb.clickhouse.ok ? 'text-danger' : ''}>
                        {hb ? (hb.clickhouse.ok ? '正常' : '异常') : '—'}
                        {hb && hb.clickhouse.failed_rows + hb.clickhouse.dropped_rows > 0 && (
                          <span className="text-warn"> · 丢 {formatNumber(hb.clickhouse.failed_rows + hb.clickhouse.dropped_rows)}</span>
                        )}
                      </td>
                      <td>{configState(p)}</td>
                      <td className="mono text-2">{formatTime(p.last_seen)}</td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="btn-ghost-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              setScope(p.name);
                            }}
                          >
                            配置
                          </button>
                          <button
                            type="button"
                            className="btn-ghost-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              remove(p.name);
                            }}
                          >
                            删除
                          </button>
                        </div>
                      </td>
                    </tr>
                    {open === p.name && (
                      <tr>
                        <td colSpan={10}>
                          <ProbeDetail probe={p} />
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <ConfigEditor key={scope} probes={probes} scope={scope} onScope={setScope} />

      {info && (
        <section className="panel">
          <div className="panel-head">
            <div className="panel-title">接入新探针</div>
          </div>
          <div className="panel-body">
            <p className="text-3" style={{ fontSize: 12, marginTop: 0 }}>
              探针首次启动时用注册令牌换取管理端签发的证书（私钥不离开探针），之后全部通信走 mTLS；ca_sha256
              固定管理端 CA，防止中间人。令牌可用环境变量 OMNIEL_ENROLL_TOKEN 提供。
            </p>
            <pre className="pt-raw" style={{ margin: 0 }}>{enrollSnippet}</pre>
          </div>
        </section>
      )}
    </>
  );
};
