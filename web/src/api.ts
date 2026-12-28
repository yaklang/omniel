import type {
  AlertPageResult,
  Flow,
  FlowDetail,
  HealthStatus,
  Overview,
  PageResult,
  ProtocolLog,
} from './types';

export async function getJSON<T>(url: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, { signal });
  if (res.status === 401) window.dispatchEvent(new Event('omniel-unauthorized'));
  if (res.status === 403) window.dispatchEvent(new Event('omniel-forbidden'));
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) msg = body.error;
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

function qs(params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '' && v !== 0) {
      sp.set(k, String(v));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

/** Also resolves with the body of a 503, which a reachable but degraded backend sends. */
export async function fetchHealth(signal?: AbortSignal): Promise<HealthStatus> {
  const res = await fetch('/api/v1/health', { signal });
  if (res.status === 401) window.dispatchEvent(new Event('omniel-unauthorized'));
  const body = (await res.json()) as Partial<HealthStatus>;
  if (!body.status || !body.backend) throw new Error(body.error ?? `HTTP ${res.status}`);
  return body as HealthStatus;
}

export function fetchOverview(window: string, signal?: AbortSignal): Promise<Overview> {
  return getJSON<Overview>(`/api/v1/overview${qs({ window })}`, signal);
}

export interface FlowQuery {
  start_ns?: number;
  end_ns?: number;
  ip?: string;
  port?: string;
  protocol?: string;
  transport?: string;
  community_id?: string;
  q?: string;
  sort?: string;
  order?: string;
  page?: number;
  page_size?: number;
}

export function fetchFlows(q: FlowQuery, signal?: AbortSignal): Promise<PageResult<Flow>> {
  return getJSON<PageResult<Flow>>(
    `/api/v1/flows${qs({
      start_ns: q.start_ns,
      end_ns: q.end_ns,
      ip: q.ip,
      port: q.port,
      protocol: q.protocol,
      transport: q.transport,
      community_id: q.community_id,
      q: q.q,
      sort: q.sort,
      order: q.order,
      page: q.page,
      page_size: q.page_size,
    })}`,
    signal,
  );
}

export function fetchFlowDetail(communityId: string, probe?: string, signal?: AbortSignal): Promise<FlowDetail> {
  return getJSON<FlowDetail>(`/api/v1/flows/detail${qs({ community_id: communityId, probe })}`, signal);
}

export interface ProtocolQuery {
  protocol?: string;
  community_id?: string;
  ip?: string;
  q?: string;
  page?: number;
  page_size?: number;
}

export function fetchProtocols(
  q: ProtocolQuery,
  signal?: AbortSignal,
): Promise<PageResult<ProtocolLog>> {
  return getJSON<PageResult<ProtocolLog>>(
    `/api/v1/protocols${qs({
      protocol: q.protocol,
      community_id: q.community_id,
      ip: q.ip,
      q: q.q,
      page: q.page,
      page_size: q.page_size,
    })}`,
    signal,
  );
}

export interface AlertQuery {
  severity?: string;
  source?: string;
  ip?: string;
  community_id?: string;
  q?: string;
  page?: number;
  page_size?: number;
}

export function fetchAlerts(q: AlertQuery, signal?: AbortSignal): Promise<AlertPageResult> {
  return getJSON<AlertPageResult>(
    `/api/v1/alerts${qs({
      severity: q.severity,
      source: q.source,
      ip: q.ip,
      community_id: q.community_id,
      q: q.q,
      page: q.page,
      page_size: q.page_size,
    })}`,
    signal,
  );
}

// JSON.parse rounds integers above MAX_SAFE_INTEGER, such as current Unix
// nanoseconds. For those, returns at least the distance to the next number, so
// widening a range by it keeps the first and last packet inside.
const roundingError = (ns: number) => (ns > Number.MAX_SAFE_INTEGER ? ns * Number.EPSILON : 0);

export function buildPCAPUrl(communityId: string, startNs?: number, endNs?: number, vlan?: number, probe?: string): string {
  return `/api/v1/flows/pcap${qs({
    community_id: communityId,
    start_ns: startNs && startNs - roundingError(startNs),
    end_ns: endNs && endNs + roundingError(endNs),
    vlan: vlan?.toString(), // qs drops the number 0, which means untagged
    probe,
  })}`;
}
