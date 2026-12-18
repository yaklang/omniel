import React, { useMemo, useState } from 'react';
import { IconCheck, IconChevronDown, IconChevronRight, IconCopy, IconSearch } from './Icons';

interface ProtocolTreeProps {
  fields: Record<string, unknown> | null;
  defaultExpandDepth?: number;
}

function matchesSearch(key: string, value: unknown, needle: string): boolean {
  if (!needle) return true;
  if (key.toLowerCase().includes(needle)) return true;
  if (value === null || value === undefined) return 'null'.includes(needle);
  if (typeof value === 'object') {
    if (Array.isArray(value)) {
      return value.some((item, i) => matchesSearch(`[${i}]`, item, needle));
    }
    return Object.entries(value as Record<string, unknown>).some(([k, v]) =>
      matchesSearch(k, v, needle),
    );
  }
  return String(value).toLowerCase().includes(needle);
}

interface TreeNodeProps {
  name: string;
  value: unknown;
  depth: number;
  expandMode: 'auto' | 'all' | 'none';
  defaultExpandDepth: number;
  needle: string;
}

const TreeNode: React.FC<TreeNodeProps> = ({
  name,
  value,
  depth,
  expandMode,
  defaultExpandDepth,
  needle,
}) => {
  const isObj = value !== null && typeof value === 'object';
  const isArr = Array.isArray(value);
  const [localOpen, setLocalOpen] = useState<boolean | null>(null);

  if (!matchesSearch(name, value, needle)) {
    return null;
  }

  const open =
    localOpen !== null
      ? localOpen
      : needle
        ? true
        : expandMode === 'all'
          ? true
          : expandMode === 'none'
            ? false
            : depth < defaultExpandDepth;

  if (!isObj) {
    let valClass = 'pt-val-str';
    let rendered = String(value);
    if (value === null || value === undefined) {
      valClass = 'pt-val-null';
      rendered = 'null';
    } else if (typeof value === 'number') {
      valClass = 'pt-val-num';
    } else if (typeof value === 'boolean') {
      valClass = 'pt-val-bool';
    } else {
      rendered = `"${rendered}"`;
    }
    const keyHit = needle && name.toLowerCase().includes(needle);
    const valHit = needle && rendered.toLowerCase().includes(needle);

    return (
      <div className="pt-row" style={{ paddingLeft: depth * 18 + 18 }}>
        <span className={`pt-key ${keyHit ? 'pt-hit' : ''}`}>{name}</span>
        <span className="pt-colon">:</span>
        <span className={`${valClass} ${valHit ? 'pt-hit' : ''}`}>{rendered}</span>
      </div>
    );
  }

  const entries: [string, unknown][] = isArr
    ? (value as unknown[]).map((v, i) => [`[${i}]`, v])
    : Object.entries(value as Record<string, unknown>);
  const summary = isArr ? `Array(${entries.length})` : `{${entries.length} fields}`;

  return (
    <div className="pt-branch">
      <button
        type="button"
        className="pt-row pt-toggle"
        style={{ paddingLeft: depth * 18 }}
        onClick={() => setLocalOpen(!open)}
      >
        <span className="pt-caret">
          {open ? <IconChevronDown size={13} /> : <IconChevronRight size={13} />}
        </span>
        <span className="pt-key">{name}</span>
        <span className="pt-meta">{summary}</span>
      </button>
      {open && (
        <div className="pt-children">
          {entries.map(([k, v]) => (
            <TreeNode
              key={k}
              name={k}
              value={v}
              depth={depth + 1}
              expandMode={expandMode}
              defaultExpandDepth={defaultExpandDepth}
              needle={needle}
            />
          ))}
        </div>
      )}
    </div>
  );
};

export const ProtocolTree: React.FC<ProtocolTreeProps> = ({
  fields,
  defaultExpandDepth = 2,
}) => {
  const [search, setSearch] = useState('');
  const [expandMode, setExpandMode] = useState<'auto' | 'all' | 'none'>('auto');
  const [expandSeq, setExpandSeq] = useState(0);
  const [rawMode, setRawMode] = useState(false);
  const [copied, setCopied] = useState(false);

  const needle = search.trim().toLowerCase();
  const entries = useMemo(() => (fields ? Object.entries(fields) : []), [fields]);

  if (!fields || entries.length === 0) {
    return <div className="empty-inline">无解析字段</div>;
  }

  const handleCopy = () => {
    navigator.clipboard?.writeText(JSON.stringify(fields, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="pt-wrap">
      <div className="pt-toolbar">
        <div className="pt-search">
          <IconSearch size={13} />
          <input
            type="text"
            placeholder="过滤字段名或值…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <div className="pt-actions">
          {!rawMode && (
            <>
              <button
                type="button"
                className="btn-ghost-xs"
                onClick={() => {
                  setExpandMode('all');
                  setExpandSeq((s) => s + 1);
                }}
              >
                全部展开
              </button>
              <button
                type="button"
                className="btn-ghost-xs"
                onClick={() => {
                  setExpandMode('none');
                  setExpandSeq((s) => s + 1);
                }}
              >
                全部折叠
              </button>
            </>
          )}
          <button
            type="button"
            className={`btn-ghost-xs ${rawMode ? 'active' : ''}`}
            onClick={() => setRawMode((r) => !r)}
          >
            {rawMode ? '树形视图' : 'Raw JSON'}
          </button>
          <button type="button" className="btn-ghost-xs" onClick={handleCopy}>
            {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
            <span>{copied ? '已复制' : '复制'}</span>
          </button>
        </div>
      </div>

      {rawMode ? (
        <pre className="pt-raw">{JSON.stringify(fields, null, 2)}</pre>
      ) : (
        <div className="pt-tree" key={expandSeq}>
          {entries.map(([k, v]) => (
            <TreeNode
              key={k}
              name={k}
              value={v}
              depth={0}
              expandMode={expandMode}
              defaultExpandDepth={defaultExpandDepth}
              needle={needle}
            />
          ))}
        </div>
      )}
    </div>
  );
};
