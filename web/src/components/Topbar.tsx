import React, { useEffect, useRef, useState } from 'react';
import { ROLE_LABEL, useAuth } from '../auth';
import { type ThemePref, useTheme } from '../theme';
import type { HealthStatus } from '../types';
import { IconCheck, IconMoon, IconSearch, IconSun } from './Icons';

const THEMES: { value: ThemePref; label: string }[] = [
  { value: 'system', label: '跟随系统' },
  { value: 'light', label: '浅色' },
  { value: 'dark', label: '深色' },
];

interface TopbarProps {
  health: HealthStatus | null;
  onSearch?: (text: string) => void; // absent when the user may not query flows
  onAccount: () => void;
}

export const Topbar: React.FC<TopbarProps> = ({ health, onSearch, onAccount }) => {
  const { me, logout } = useAuth();
  const { pref, dark, setPref } = useTheme();
  const [text, setText] = useState('');
  const [open, setOpen] = useState(false);
  const account = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!account.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <header className="topbar">
      {onSearch && (
        <form
          className="topbar-search"
          role="search"
          onSubmit={(e) => {
            e.preventDefault();
            if (text.trim()) onSearch(text.trim());
          }}
        >
          <IconSearch size={14} />
          <input
            aria-label="搜索 IP、Community ID"
            placeholder="搜索 IP、Community ID"
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        </form>
      )}
      <span className="grow" />
      <span className="health-pill" title={health ? `后端 ${health.backend} (${health.status})` : undefined}>
        <span className={`status-dot ${!health ? 'idle' : health.status === 'ok' ? '' : 'bad'}`} />
        {!health ? '检查中' : health.status === 'ok' ? '运行正常' : '后端异常'}
      </span>
      <button
        type="button"
        className="icon-btn"
        aria-label={dark ? '切换到浅色' : '切换到深色'}
        title={dark ? '切换到浅色' : '切换到深色'}
        onClick={() => setPref(dark ? 'light' : 'dark')}
      >
        {dark ? <IconMoon size={16} /> : <IconSun size={16} />}
      </button>
      <div className="account" ref={account}>
        <button
          type="button"
          className="icon-btn avatar"
          aria-label={`账户：${me.user} · ${ROLE_LABEL[me.role]}`}
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
        >
          {me.user.slice(0, 1).toUpperCase()}
        </button>
        {open && (
          <div className="menu">
            <div className="menu-head">
              {me.user} · {ROLE_LABEL[me.role]}
            </div>
            <hr />
            <div className="menu-label">外观</div>
            {THEMES.map((t) => (
              <button key={t.value} type="button" aria-pressed={pref === t.value} onClick={() => setPref(t.value)}>
                {t.label}
                {pref === t.value && <IconCheck />}
              </button>
            ))}
            <hr />
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onAccount();
              }}
            >
              我的账户
            </button>
            <button type="button" className="danger" onClick={logout}>
              退出登录
            </button>
          </div>
        )}
      </div>
    </header>
  );
};
