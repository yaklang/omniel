import React, { useCallback, useEffect, useState } from 'react';
import { fetchHealth } from './api';
import { IconActivity, IconAlert, IconFlows, IconLayers } from './components/Icons';
import { AlertsPage } from './pages/AlertsPage';
import { FleetPage } from './pages/FleetPage';
import { AssetsPage, IconAssets } from './pages/AssetsPage';
import { FilesPage, IconFiles } from './pages/FilesPage';
import { FlowDetailPage } from './pages/FlowDetailPage';
import { FlowsPage } from './pages/FlowsPage';
import { OverviewPage } from './pages/OverviewPage';
import { ProtocolsPage } from './pages/ProtocolsPage';
import { atLeast, ROLE_LABEL, useAuth } from './auth';
import { IconShield, IconUsers } from './components/AuthIcons';
import { AccountPage } from './pages/AccountPage';
import { AuditPage } from './pages/AuditPage';
import { UsersPage } from './pages/UsersPage';
import type { HealthStatus } from './types';

type Route =
  | { page: 'overview' }
  | { page: 'flows'; protocol?: string }
  | { page: 'flow-detail'; communityId: string; probe?: string; from?: 'overview' | 'flows' | 'protocols' | 'alerts' | 'assets' | 'files' }
  | { page: 'protocols' }
  | { page: 'alerts' }
  | { page: 'users' }
  | { page: 'audit' }
  | { page: 'account' }
  | { page: 'fleet' }
  | { page: 'assets' }
  | { page: 'files' };

function parseLocation(): Route {
  const path = window.location.pathname;
  const sp = new URLSearchParams(window.location.search);
  if (path === '/flows/detail') {
    const cid = sp.get('community_id') ?? '';
    if (cid) return { page: 'flow-detail', communityId: cid, probe: sp.get('probe') || undefined };
    return { page: 'flows' };
  }
  if (path === '/flows') {
    return { page: 'flows', protocol: sp.get('protocol') ?? '' };
  }
  if (path === '/protocols') {
    return { page: 'protocols' };
  }
  if (path === '/alerts') {
    return { page: 'alerts' };
  }
  if (path === '/users' || path === '/audit' || path === '/account') {
    return { page: path.slice(1) as 'users' | 'audit' | 'account' };
  }
  if (path === '/fleet') {
    return { page: 'fleet' };
  }
  if (path === '/assets') {
    return { page: 'assets' };
  }
  if (path === '/files') {
    return { page: 'files' };
  }
  return { page: 'overview' };
}

function routeToUrl(r: Route): string {
  switch (r.page) {
    case 'overview':
      return '/';
    case 'flows':
      return r.protocol ? `/flows?protocol=${encodeURIComponent(r.protocol)}` : '/flows';
    case 'flow-detail':
      return `/flows/detail?community_id=${encodeURIComponent(r.communityId)}` +
        (r.probe ? `&probe=${encodeURIComponent(r.probe)}` : '');
    case 'protocols':
      return '/protocols';
    case 'alerts':
      return '/alerts';
    case 'users':
    case 'audit':
    case 'account':
      return `/${r.page}`;
    case 'fleet':
      return '/fleet';
    case 'assets':
      return '/assets';
    case 'files':
      return '/files';
  }
}

const HEALTH_INTERVAL_MS = 15000;

export const App: React.FC = () => {
  const [route, setRoute] = useState<Route>(() => parseLocation());
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const { me, logout } = useAuth();

  const navigate = useCallback((next: Route) => {
    const url = routeToUrl(next);
    if (window.location.pathname + window.location.search !== url) {
      window.history.pushState(null, '', url);
    }
    setRoute(next);
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    const onPop = () => setRoute(parseLocation());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    let timer: number | undefined;
    const check = () => {
      fetchHealth(ac.signal)
        .catch((): HealthStatus => ({ status: 'degraded', backend: 'offline' }))
        .then((h) => {
          if (ac.signal.aborted) return;
          setHealth(h);
          timer = window.setTimeout(check, HEALTH_INTERVAL_MS);
        });
    };
    check();
    return () => {
      ac.abort();
      window.clearTimeout(timer);
    };
  }, []);

  const openFlow = useCallback(
    (cid: string, probe?: string) => {
      // Only the overview, flows, protocols, alerts and files pages open flows.
      const from =
        route.page === 'flow-detail'
          ? route.from
          : (route.page as 'overview' | 'flows' | 'protocols' | 'alerts' | 'files');
      navigate({ page: 'flow-detail', communityId: cid, probe, from });
    },
    [navigate, route],
  );

  // Viewers have no access to flows; the shared pages render no links to them.
  const canQuery = atLeast(me.role, 'analyst');

  const activeNav =
    route.page === 'flow-detail' ? (route.from ?? 'flows') : route.page;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">O</div>
          <div>
            <div className="brand-name">Omniel</div>
            <div className="brand-sub">Full-Traffic Analysis</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="主导航">
          <button
            type="button"
            className={`nav-item ${activeNav === 'overview' ? 'active' : ''}`}
            onClick={() => navigate({ page: 'overview' })}
          >
            <IconActivity />
            <span>概览仪表盘</span>
          </button>
          {atLeast(me.role, 'analyst') && (
            <button
              type="button"
              className={`nav-item ${activeNav === 'flows' ? 'active' : ''}`}
              onClick={() => navigate({ page: 'flows' })}
            >
              <IconFlows />
              <span>会话检索</span>
            </button>
          )}
          {atLeast(me.role, 'analyst') && (
            <button
              type="button"
              className={`nav-item ${activeNav === 'protocols' ? 'active' : ''}`}
              onClick={() => navigate({ page: 'protocols' })}
            >
              <IconLayers />
              <span>协议日志</span>
            </button>
          )}
          <button
            type="button"
            className={`nav-item ${activeNav === 'alerts' ? 'active' : ''}`}
            onClick={() => navigate({ page: 'alerts' })}
          >
            <IconAlert />
            <span>威胁告警</span>
          </button>
          {health && health.assets_enabled !== false && atLeast(me.role, 'analyst') && (
            <button
              type="button"
              className={`nav-item ${activeNav === 'assets' ? 'active' : ''}`}
              onClick={() => navigate({ page: 'assets' })}
            >
              <IconAssets />
              <span>资产清单</span>
            </button>
          )}
          {health && health.backend !== 'manager' && atLeast(me.role, 'analyst') && (
            <button
              type="button"
              className={`nav-item ${activeNav === 'files' ? 'active' : ''}`}
              onClick={() => navigate({ page: 'files' })}
            >
              <IconFiles />
              <span>文件还原</span>
            </button>
          )}
          {atLeast(me.role, 'admin') && (
            <button
              type="button"
              className={`nav-item ${activeNav === 'users' ? 'active' : ''}`}
              onClick={() => navigate({ page: 'users' })}
            >
              <IconUsers />
              <span>用户与权限</span>
            </button>
          )}
          {atLeast(me.role, 'admin') && (
            <button
              type="button"
              className={`nav-item ${activeNav === 'audit' ? 'active' : ''}`}
              onClick={() => navigate({ page: 'audit' })}
            >
              <IconShield />
              <span>审计日志</span>
            </button>
          )}
          {health?.backend === 'manager' && atLeast(me.role, 'admin') && (
            <button
              type="button"
              className={`nav-item ${activeNav === 'fleet' ? 'active' : ''}`}
              onClick={() => navigate({ page: 'fleet' })}
            >
              <IconLayers />
              <span>探针管理</span>
            </button>
          )}
        </nav>

        <div className="sidebar-foot">
          <div className="user-pill">
            <button type="button" className="btn-ghost-xs" onClick={() => navigate({ page: 'account' })}>
              {me.user} · {ROLE_LABEL[me.role]}
            </button>
            <button type="button" className="btn-ghost-xs" onClick={logout}>
              退出
            </button>
          </div>
          <div className="health-pill">
            <span className={`status-dot ${health?.status === 'ok' ? '' : 'bad'}`} />
            <span>
              {health ? `后端 ${health.backend} (${health.status})` : '检查后端状态…'}
            </span>
          </div>
          <div className="mono">Community ID v1 · UTC ns</div>
        </div>
      </aside>

      <main className="main-area">
        {route.page === 'overview' && (
          <OverviewPage
            manager={health?.backend === 'manager'}
            onOpenFlow={canQuery ? openFlow : undefined}
            onFilterProtocol={canQuery ? (proto) => navigate({ page: 'flows', protocol: proto }) : undefined}
            onGoAlerts={() => navigate({ page: 'alerts' })}
          />
        )}
        {route.page === 'flows' && (
          <FlowsPage manager={health?.backend === 'manager'} initialProtocol={route.protocol} onOpenFlow={openFlow} />
        )}
        {route.page === 'flow-detail' && (
          <FlowDetailPage
            communityId={route.communityId}
            probe={route.probe}
            onBack={() =>
              navigate(
                route.from === 'alerts'
                  ? { page: 'alerts' }
                  : route.from === 'protocols'
                    ? { page: 'protocols' }
                    : route.from === 'overview'
                      ? { page: 'overview' }
                      : route.from === 'files'
                        ? { page: 'files' }
                        : { page: 'flows' },
              )
            }
          />
        )}
        {route.page === 'protocols' && <ProtocolsPage onOpenFlow={openFlow} />}
        {route.page === 'alerts' && <AlertsPage onOpenFlow={canQuery ? openFlow : undefined} />}
        {route.page === 'users' && <UsersPage />}
        {route.page === 'audit' && <AuditPage />}
        {route.page === 'account' && <AccountPage />}
        {route.page === 'fleet' && <FleetPage />}
        {/* Wait until it is known whether the backend has an inventory. */}
        {route.page === 'assets' && health && (
          health.assets_enabled === false ? (
            <div className="empty-inline">资产采集未启用（assets.enabled），没有资产清单。</div>
          ) : (
            <AssetsPage manager={health.backend === 'manager'} />
          )
        )}
        {/* Only sensors serve files; wait until the backend is known. */}
        {route.page === 'files' && health && (
          health.backend === 'manager' ? (
            <div className="empty-inline">管理端不提供文件还原，请在探针的控制台查看。</div>
          ) : (
            <FilesPage onOpenFlow={openFlow} />
          )
        )}
      </main>
    </div>
  );
};
