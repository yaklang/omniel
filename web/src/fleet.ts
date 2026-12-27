// Fleet management API of omniel-manager (/api/v1/fleet/*).

export interface CoreStats {
  core: number;
  packets: number;
  drops: number;
  events: number;
  flows: number;
  feed_errors: number;
  sink_errors: number;
  pps: number;
  load: number;
}

export interface Heartbeat {
  version: string;
  hostname: string;
  started_at: string;
  interface: string;
  pps: number;
  bps: number;
  drop_rate: number;
  cores: CoreStats[] | null;
  disk: { path: string; total_bytes: number; free_bytes: number; max_bytes: number };
  clickhouse: {
    database: string;
    ok: boolean;
    error?: string;
    rows: number;
    dropped_rows: number;
    failed_rows: number;
  };
  config: { version: number; pending_restart?: string[]; error?: string };
}

export interface Probe {
  name: string;
  status: 'online' | 'offline' | 'never';
  enrolled_at: string;
  cert_expires: string;
  last_seen?: string;
  remote_addr?: string;
  database: string;
  desired_version: number;
  heartbeat?: Heartbeat;
  config?: { version: number; yaml: string };
}

export interface Revision {
  revision: number;
  yaml?: string;
  note?: string;
  at: string;
}

export interface ScopeView {
  scope: string;
  current: Revision;
  history: Revision[];
}

export interface FleetInfo {
  ca_sha256: string;
  tls_names: string[];
  agent_listen: string;
  database: string;
  probe_prefix: string;
}

async function call<T>(method: string, url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method,
    headers: {
      'X-Requested-With': 'omniel',
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) window.dispatchEvent(new Event('omniel-unauthorized'));
  if (res.status === 403) window.dispatchEvent(new Event('omniel-forbidden'));
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const b = (await res.json()) as { error?: string };
      if (b.error) msg = b.error;
    } catch {
      // non-JSON error body
    }
    throw new Error(msg);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

const enc = encodeURIComponent;

export const fleetInfo = () => call<FleetInfo>('GET', '/api/v1/fleet/info');
export const listProbes = () => call<Probe[]>('GET', '/api/v1/fleet/probes');
export const getProbe = (name: string) => call<Probe>('GET', `/api/v1/fleet/probes/${enc(name)}`);
export const deleteProbe = (name: string) => call<void>('DELETE', `/api/v1/fleet/probes/${enc(name)}`);
export const getScope = (scope: string) => call<ScopeView>('GET', `/api/v1/fleet/config/${enc(scope)}`);
export const getRevision = (scope: string, rev: number) =>
  call<Revision>('GET', `/api/v1/fleet/config/${enc(scope)}/${rev}`);
export const putScope = (scope: string, yaml: string, note: string) =>
  call<Revision>('PUT', `/api/v1/fleet/config/${enc(scope)}`, { yaml, note });
