import React, { useCallback, useEffect, useState } from 'react';
import { getJSON } from '../api';
import { IconDownload, IconSearch } from '../components/Icons';
import { formatBytes, formatTimeNs } from '../format';

// Served by internal/files (GET /api/v1/files, /detail, /download).
export interface FileRow {
  ts_ns: number;
  community_id: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  transport: string;
  protocol: string;
  direction: string;
  filename: string;
  uri: string;
  host: string;
  content_type: string;
  mime: string;
  declared_size: number;
  size: number;
  complete: boolean;
  incomplete: string;
  md5: string;
  sha1: string;
  sha256: string;
  storage: string;
}

interface FilePage {
  items: FileRow[];
  total: number;
  page: number;
  page_size: number;
  vault: boolean;
}

interface FileDetail {
  sha256: string;
  available: boolean;
  sightings: FileRow[];
  total: number;
}

export const IconFiles: React.FC<{ size?: number }> = ({ size = 16 }) => (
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
    <path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
    <path d="M14 3v6h6" />
  </svg>
);

const PAGE_SIZE = 25;

const STORAGE_LABEL: Record<string, string> = {
  off: '仅哈希',
  stored: '已保存',
  duplicate: '已保存(重复)',
  policy: '策略未选',
  incomplete: '不完整',
  empty: '空文件',
  too_large: '超出大小',
  no_buffer: '缓冲不足',
  busy: '队列满',
  error: '写入失败',
};

const DIRECTION_LABEL: Record<string, string> = { download: '下载', upload: '上传' };

function fileName(f: FileRow): string {
  return f.filename || f.uri || '(无名)';
}

function endpoint(ip: string, port: number): string {
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

export const FilesPage: React.FC<{ onOpenFlow: (cid: string) => void }> = ({ onOpenFlow }) => {
  const [q, setQ] = useState('');
  const [ip, setIp] = useState('');
  const [protocol, setProtocol] = useState('');
  const [stored, setStored] = useState(false);
  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState({ q: '', ip: '', protocol: '' });

  const [data, setData] = useState<FilePage | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [opened, setOpened] = useState<{ sha256: string } | null>(null);
  const [selected, setSelected] = useState<FileDetail | null>(null);

  const load = useCallback(
    (signal?: AbortSignal) => {
      setLoading(true);
      setErr(null);
      const sp = new URLSearchParams();
      if (filter.q) sp.set('q', filter.q);
      if (filter.ip) sp.set('ip', filter.ip);
      if (filter.protocol) sp.set('protocol', filter.protocol);
      if (stored) sp.set('stored', '1');
      sp.set('page', String(page));
      sp.set('page_size', String(PAGE_SIZE));
      getJSON<FilePage>(`/api/v1/files?${sp}`, signal)
        .then(setData)
        .catch((e: Error) => {
          if (e.name !== 'AbortError') setErr(e.message);
        })
        .finally(() => setLoading(false));
    },
    [filter, stored, page],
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
    getJSON<FileDetail>(`/api/v1/files/detail?sha256=${encodeURIComponent(opened.sha256)}`, ac.signal)
      .then((d) => {
        if (ac.signal.aborted) return;
        setSelected(d);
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
    setFilter({ q: q.trim(), ip: ip.trim(), protocol });
  };

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">文件还原</h1>
          <p className="page-sub">
            从 HTTP、SMB2、FTP、TFTP 还原的文件：文件名、类型、大小、完整性与 MD5/SHA1/SHA256
            {data && !data.vault && ' · 当前只记录哈希，未开启内容保存（files.store）'}
          </p>
        </div>
      </div>

      {selected && <FileDetailView detail={selected} onClose={closeDetail} onOpenFlow={onOpenFlow} />}

      <form className="filter-bar" onSubmit={handleSubmit}>
        <input
          className="input input-lg"
          placeholder="文件名、URI、Host，或 MD5/SHA1/SHA256"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <input className="input input-md mono" placeholder="IP" value={ip} onChange={(e) => setIp(e.target.value)} />
        <select className="input input-md" value={protocol} onChange={(e) => setProtocol(e.target.value)}>
          <option value="">全部协议</option>
          <option value="http">HTTP</option>
          <option value="smb2">SMB2</option>
          <option value="ftp">FTP</option>
          <option value="tftp">TFTP</option>
        </select>
        <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
          <input
            type="checkbox"
            checked={stored}
            onChange={(e) => {
              setStored(e.target.checked);
              setPage(1);
            }}
          />
          仅已保存
        </label>
        <button type="submit" className="btn btn-primary" disabled={loading}>
          <IconSearch size={14} />
          <span>筛选</span>
        </button>
        <button
          type="button"
          className="btn"
          onClick={() => {
            setQ('');
            setIp('');
            setProtocol('');
            setStored(false);
            setPage(1);
            setFilter({ q: '', ip: '', protocol: '' });
          }}
        >
          重置
        </button>
      </form>

      {err && <div className="error-banner">加载文件失败：{err}</div>}

      <section className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>时间 (UTC)</th>
                <th>文件</th>
                <th>协议</th>
                <th>发送 → 接收</th>
                <th>类型</th>
                <th>大小</th>
                <th>SHA256</th>
                <th>存储</th>
              </tr>
            </thead>
            <tbody>
              {!data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="empty-inline">
                    {loading ? '正在加载文件…' : '暂无匹配文件'}
                  </td>
                </tr>
              ) : (
                data.items.map((f, i) => (
                  <tr
                    key={`${f.community_id}-${f.ts_ns}-${i}`}
                    className={f.sha256 ? 'clickable' : ''}
                    onClick={() => f.sha256 && setOpened({ sha256: f.sha256 })}
                  >
                    <td className="mono text-dim" style={{ whiteSpace: 'nowrap' }}>
                      {formatTimeNs(f.ts_ns, true).replace(' UTC', '')}
                    </td>
                    <td>
                      <div style={{ fontWeight: 500, wordBreak: 'break-all' }}>{fileName(f)}</div>
                      {f.host && (
                        <div className="mono text-muted" style={{ fontSize: 11 }}>
                          {f.host}
                        </div>
                      )}
                    </td>
                    <td>
                      <span className="badge badge-proto">{f.protocol}</span>{' '}
                      <span className="text-muted">{DIRECTION_LABEL[f.direction] ?? f.direction}</span>
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap', fontSize: 12 }}>
                      {endpoint(f.src_ip, f.src_port)} → {endpoint(f.dst_ip, f.dst_port)}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {f.mime || '—'}
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {formatBytes(f.size)}
                      {!f.complete && (
                        <span className="badge badge-medium" title={f.incomplete} style={{ marginLeft: 4 }}>
                          不完整
                        </span>
                      )}
                    </td>
                    <td className="mono text-dim" style={{ fontSize: 11 }} title={f.sha256}>
                      {f.sha256 ? `${f.sha256.slice(0, 16)}…` : '—'}
                    </td>
                    <td>{STORAGE_LABEL[f.storage] ?? f.storage}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="pager">
          <span>
            共 <strong className="mono">{data?.total ?? 0}</strong> 个文件 · 第{' '}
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

const FileDetailView: React.FC<{
  detail: FileDetail;
  onClose: () => void;
  onOpenFlow: (cid: string) => void;
}> = ({ detail: d, onClose, onOpenFlow }) => {
  const f = d.sightings[0];
  return (
    <section className="detail-hero" style={{ marginBottom: 12 }}>
      <div className="detail-tuple">
        <div className="tuple-flow mono">
          <span style={{ wordBreak: 'break-all' }}>{fileName(f)}</span>
          {f.mime && <span className="badge badge-trans">{f.mime}</span>}
        </div>
        <div className="head-actions">
          {d.available && (
            <a
              href={`/api/v1/files/download?sha256=${d.sha256}`}
              className="btn btn-primary"
              title="以 .bin 附件下载，可能是恶意文件，请在隔离环境中分析"
            >
              <IconDownload size={15} />
              <span>下载文件</span>
            </a>
          )}
          <button type="button" className="btn" onClick={onClose}>
            关闭
          </button>
        </div>
      </div>

      <div className="meta-grid">
        <div className="meta-cell">
          <span className="meta-k">SHA256</span>
          <span className="meta-v mono" style={{ wordBreak: 'break-all' }}>
            {d.sha256}
          </span>
        </div>
        <div className="meta-cell">
          <span className="meta-k">SHA1</span>
          <span className="meta-v mono">{f.sha1}</span>
        </div>
        <div className="meta-cell">
          <span className="meta-k">MD5</span>
          <span className="meta-v mono">{f.md5}</span>
        </div>
        <div className="meta-cell">
          <span className="meta-k">大小</span>
          <span className="meta-v mono">
            {formatBytes(f.size)} ({f.size} B)
          </span>
        </div>
        <div className="meta-cell">
          <span className="meta-k">内容</span>
          <span className="meta-v">{d.available ? '已保存，可下载' : '未保存或已被淘汰'}</span>
        </div>
        <div className="meta-cell">
          <span className="meta-k">出现次数</span>
          <span className="meta-v mono">{d.total}</span>
        </div>
      </div>

      <div className="table-wrap" style={{ marginTop: 12 }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>时间 (UTC)</th>
              <th>文件名 / URI</th>
              <th>协议</th>
              <th>发送 → 接收</th>
              <th>声明 / 实际大小</th>
              <th>完整性</th>
              <th>会话</th>
            </tr>
          </thead>
          <tbody>
            {d.sightings.map((s, i) => (
              <tr key={`${s.community_id}-${s.ts_ns}-${i}`}>
                <td className="mono text-dim" style={{ whiteSpace: 'nowrap' }}>
                  {formatTimeNs(s.ts_ns, true).replace(' UTC', '')}
                </td>
                <td style={{ wordBreak: 'break-all' }}>
                  <div>{s.filename || '—'}</div>
                  <div className="mono text-muted" style={{ fontSize: 11 }}>
                    {s.host}
                    {s.uri}
                  </div>
                </td>
                <td>
                  {s.protocol} {DIRECTION_LABEL[s.direction] ?? s.direction}
                </td>
                <td className="mono" style={{ whiteSpace: 'nowrap', fontSize: 12 }}>
                  {endpoint(s.src_ip, s.src_port)} → {endpoint(s.dst_ip, s.dst_port)}
                </td>
                <td className="mono">
                  {s.declared_size >= 0 ? formatBytes(s.declared_size) : '—'} / {formatBytes(s.size)}
                </td>
                <td>{s.complete ? '完整' : s.incomplete || '不完整'}</td>
                <td>
                  {s.community_id && (
                    <button type="button" className="btn-ghost-xs" onClick={() => onOpenFlow(s.community_id)}>
                      查看会话
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
};
