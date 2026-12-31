import React, { useEffect, useRef, useState } from 'react';
import { call } from '../auth';
import { IconExternal } from '../components/Icons';
import { confirmDanger } from '../components/Confirm';

const endpoint = '/api/v1/platform';
const levels = ['未知', '信息', '低危', '中危', '高危', '严重'];
const capabilities: Record<string, string> = { alerts: '告警上报', lookup: '流量回查', intel: '情报接收' };
const verification: Record<string, string> = { blocked: '已挡住', quiet: '未见流量', answered: '仍有应答', elsewhere: '其他位置仍有流量' };
const verdict: Record<string, string> = { pending: '研判中', benign: '良性', suspicious: '可疑', malicious: '恶意' };
const reasons: Record<string, string> = {
  own_address: '自家地址', registered: '已登记', logged_in: '已登录', ai_declined: 'AI 拒绝',
  person_declined: '人工拒绝', limit: '已达限额', failed: '执行失败', other: '其他原因',
};
const label = (dict: Record<string, string>, key: string) => Object.hasOwn(dict, key) ? dict[key] : '未知';
const utc = (v?: string) => v && !v.startsWith('0001') && Number.isFinite(Date.parse(v))
  ? new Date(v).toISOString().slice(5, 19).replace('T', ' ') : '—';

type Activity = { last: string; count: number };
type Row = {
  time: string; source: string; via?: string; title: string; severity: string; raised: boolean;
  result: {
    id: string; status: string; alerted: boolean;
    incident?: { verdict: string; url: string };
    block: { state: string; point: { label: string }; expiresAt: string; reason: string; url: string };
  };
};
type Status = {
  url: string; name: string; group: string; enabled: boolean; managed: boolean; locked?: string[]; local?: boolean; error: string; warning?: string;
  least: number; alertsOnly: boolean; rules?: Record<string, string>;
  alerts: boolean; reporting: Activity; lookup: boolean; lookupAvailable: boolean; queries: Activity;
  intel: boolean; synced: string; indicators: number; verified: string; verification: string;
  rows?: Row[];
};

function outcome({ status, block, incident, alerted }: Row['result']) {
  if (!status || status === 'not_found') return '待确认';
  if (status !== 'stored') return '未知';
  switch (block.state) {
    case 'active': return <span className="badge badge-bad">已封锁</span>;
    case 'ended': return '已解封';
    case 'proposed': return '待审批';
    case 'refused': return '未封锁 · ' + label(reasons, block.reason);
    case 'none': return incident ? label(verdict, incident.verdict) : alerted ? '已告警' : '已存证';
    default: return '未知';
  }
}

function safeLink(url: string | undefined, origin: string) {
  if (!url) return;
  try {
    const u = new URL(url);
    if (!u.username && !u.password && u.protocol === 'https:' && u.origin === new URL(origin).origin) return u.href;
  } catch { return; }
}

export function preview(code: string): { url: string; caps: string[] } | undefined {
  try {
    const [prefix, head, id, secret, ...extra] = code.split('.');
    if (prefix !== 'oxl1' || !id || !secret || extra.length) return;
    const bytes = Uint8Array.from(atob(head.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
    const { u, p, c } = JSON.parse(new TextDecoder().decode(bytes));
    const url = new URL(u);
    if (p === 'ndr' && url.protocol === 'https:' && url.origin === u && Array.isArray(c) && c.every(v => typeof v === 'string')) {
      return { url: u, caps: c };
    }
  } catch { return; }
}

type Action = 'link' | 'settings' | 'disable';
type Save = (action: Action, data?: object) => Promise<void>;

function Settings({ status, action, save, close }: { status: Status; action: Action; save: Save; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [code, setCode] = useState('');
  const [lookup, setLookup] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const target = preview(code);
  const linking = action === 'link';
  const locked = target?.caps.filter(cap => status.locked?.includes(cap)) ?? [];
  const conflict = locked.length
    ? locked.map(v => label(capabilities, v)).join('、') + '由部署配置，请生成不含此项的码或移除部署变量'
    : status.managed && target && target.url !== status.url ? '请使用部署指定的 OpenXDR 地址' : '';
  const editAlerts = !linking || (target?.caps.includes('alerts') && !conflict);
  useEffect(() => { dialog.current?.showModal(); }, []);
  const submit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busy || conflict || (linking && !target)) return;
    const data = new FormData(e.currentTarget);
    setBusy(true);
    setError('');
    try {
      await save(action, {
        code, url: target?.url, name: data.get('name'), lookupUrl: data.get('lookupUrl'), lookupCa: data.get('lookupCa'),
        ...(editAlerts && { least: Number(data.get('least')), alertsOnly: data.has('alertsOnly'), rules: status.rules }),
      });
      close();
    } catch (e) {
      setError((e as Error).message);
      setCode('');
      setLookup(false);
    } finally { setBusy(false); }
  };
  return (
    <dialog ref={dialog} className="dialog" aria-labelledby="link-title" onCancel={e => busy ? e.preventDefault() : close()}>
      <form className="link-form" onSubmit={submit}>
        <h2 id="link-title">{linking ? '接入 OpenXDR' : '告警上报设置'}</h2>
        {linking && <>
          <label>接入码<input className="input" required autoFocus type="password" autoComplete="off" value={code}
            onChange={e => { setCode(e.target.value.trim()); setLookup(false); }} /></label>
          {code && !target && <span className="text-danger">接入码格式或产品不匹配</span>}
          {conflict && <span role="alert" className="text-danger">{conflict}</span>}
          {target && !conflict && <>
            <strong className="origin mono">{target.url}</strong>
            <div className="text-2">{target.caps.map(v => label(capabilities, v)).join(' · ')}</div>
            <label>实例名<input required maxLength={100} className="input" name="name" defaultValue={status.name || 'Omniel'} /></label>
            {target.caps.includes('lookup') && (status.lookupAvailable ?
              <label><input type="checkbox" checked={lookup} onChange={e => setLookup(e.target.checked)} />启用流量回查</label> :
              <div className="text-3">流量回查需要独立探针和 HTTPS</div>)}
            {lookup && <>
              <label>回查地址<input className="input" name="lookupUrl" type="url" required placeholder="https://sensor.example" /></label>
              <label>回查 CA（可选）<textarea className="input" name="lookupCa" placeholder="PEM" /></label>
            </>}
          </>}
        </>}
        {editAlerts && <>
          <label>起报等级<select className="select" name="least" defaultValue={status.least || 3}>
            {levels.map((v, i) => i ? <option key={i} value={i}>{v}</option> : null)}
          </select></label>
          <label><input type="checkbox" name="alertsOnly" defaultChecked={status.alertsOnly} />仅上报告警，跳过证据</label>
        </>}
        {error && <div role="alert" className="error-banner">{error}</div>}
        <div className="dialog-foot">
          <button type="button" className="btn" disabled={busy} onClick={close}>取消</button>
          <button className="btn btn-primary" disabled={busy || !!conflict || (linking && !target)}>{busy ? '提交中' : linking ? '确认接入' : '保存'}</button>
        </div>
      </form>
    </dialog>
  );
}

export function LinkPage() {
  const [status, setStatus] = useState<Status>();
  const [error, setError] = useState('');
  const [edit, setEdit] = useState<Action>();
  const revision = useRef(0);
  useEffect(() => {
    const ac = new AbortController();
    const update = async () => {
      const seq = ++revision.current;
      try {
        const data = await call<Status>('GET', endpoint, undefined, ac.signal);
        if (seq === revision.current) { setStatus(data); setError(''); }
      } catch (e) {
        if (!ac.signal.aborted && seq === revision.current) setError((e as Error).message);
      }
    };
    void update();
    const timer = window.setInterval(update, 30000);
    return () => { ac.abort(); window.clearInterval(timer); };
  }, []);
  const save: Save = async (action, data) => {
    const next = await call<Status>('POST', endpoint, { action, ...data });
    revision.current++;
    setStatus(next);
    setError('');
  };
  const disable = async () => {
    if (!await confirmDanger({ title: '停用产品对接？', body: status?.managed ? '仅停用接入码配置的能力。部署配置继续生效。' : '停止同步和回查。恢复时需重新接入。', confirm: '停用' })) return;
    try { await save('disable'); } catch (e) { setError((e as Error).message); }
  };
  if (!status) return <div className="empty-inline">{error || '加载中'}</div>;
  const s = status;
  const locked = (key: string) => s.locked?.includes(key) ?? s.managed;
  const canLink = !locked('alerts') || !locked('intel') || (s.lookupAvailable && !locked('lookup'));
  const activity = (a: Activity, unit: string) => utc(a.last) + ' · 24 小时 ' + a.count + ' ' + unit;
  const lines: [string, boolean, string, string][] = [
    ['告警上报', s.alerts, '起报等级 · ' + levels[s.least || 3], activity(s.reporting, '条')],
    ['流量回查', s.lookup, '只读', activity(s.queries, '次')],
    ['情报接收', s.intel, '每分钟同步', utc(s.synced) + ' · ' + s.indicators + ' 条'],
    ['封锁验证', s.alerts && s.lookup, '平台复查', utc(s.verified) + ' · ' + (s.verification ? label(verification, s.verification) : '暂无结果')],
  ];
  return <>
    <div className="page-head">
      <div><h1 className="page-title">产品对接</h1><p className="page-sub">{s.managed ? '由部署配置，不能在这里改' : '告警送到 OpenXDR，由平台判断和封锁'}</p></div>
      {canLink && <button className="btn btn-primary" onClick={() => setEdit('link')}>{s.url ? '重新接入' : '接入 OpenXDR'}</button>}
    </div>
    {s.warning && <div role="alert" className="error-banner">{s.warning}</div>}
    {(error || s.error) && <div className="error-banner">{error || s.error}</div>}
    <section className="panel">
      <div className="panel-head">
        <h2 className="panel-title">OpenXDR <span className="panel-meta">{s.url} {s.group}</span></h2>
        <div className="head-actions">
          <span className={'badge ' + (s.error ? 'badge-bad' : s.enabled ? 'badge-ok' : '')}>
            {s.error ? '异常' : s.enabled ? '已接入' : s.url ? '已停用' : '未接入'}
          </span>
          {s.enabled && (s.local ?? !s.managed) && <button className="btn-ghost-xs" onClick={disable}>停用</button>}
        </div>
      </div>
      <div className="table-wrap"><table className="data-table link-lines"><tbody>
        {lines.map(([name, on, info, detail], i) => <tr key={name}>
          <td>{name}</td><td className="text-3">{on && s.enabled ? info : '未启用'}</td>
          <td>{on && s.enabled ? detail : '—'}</td>
          <td>{i < 3 && locked(['alerts', 'lookup', 'intel'][i]) ? <span className="text-3">由部署配置</span> :
            i === 0 && s.enabled && on && <button className="btn-ghost-xs" onClick={() => setEdit('settings')}>设置</button>}</td>
        </tr>)}
      </tbody></table></div>
    </section>
    <section className="panel">
      <div className="panel-head"><h2 className="panel-title">最近告警的处置 <span className="panel-meta">UTC</span></h2></div>
      <div className="table-wrap"><table className="data-table">
        <thead><tr><th>时间</th><th>等级</th><th>告警</th><th>来源地址</th><th>上报</th><th>处置</th><th>封锁点</th><th>到期</th><th /></tr></thead>
        <tbody>{s.rows?.map(row => {
          const { block, incident } = row.result;
          const link = safeLink(block.url, s.url) || safeLink(incident?.url, s.url);
          return <tr key={row.result.id}>
            <td className="mono">{utc(row.time)}</td>
            <td><span className={'badge badge-' + row.severity}>{label({ high: '高危', medium: '中危', low: '低危' }, row.severity)}</span></td>
            <td>{row.title}</td><td className="mono">{row.source}{row.via && <small> 经 {row.via}</small>}</td>
            <td>{row.raised ? '已送达' : '仅证据'}</td><td>{outcome(row.result)}</td>
            <td>{block.point.label || '—'}</td><td className="mono">{utc(block.expiresAt)}</td>
            <td>{link && <a className="btn-ghost-xs" href={link} target="_blank" rel="noreferrer">在平台查看<IconExternal /></a>}</td>
          </tr>;
        })}</tbody>
      </table></div>
      {!s.rows?.length && <div className="empty-inline">暂无上报记录</div>}
    </section>
    {edit && <Settings status={s} action={edit} save={save} close={() => setEdit(undefined)} />}
  </>;
}
