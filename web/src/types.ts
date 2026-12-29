export type Severity = 'high' | 'medium' | 'low';

export interface Flow {
  probe: string;
  community_id: string;
  transport: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  vlan?: number;
  first_seen_ns: number;
  last_seen_ns: number;
  duration_ns: number;
  packets_c2s: number;
  packets_s2c: number;
  total_packets: number;
  bytes_c2s: number;
  bytes_s2c: number;
  total_bytes: number;
  tcp_flags_c2s?: number;
  tcp_flags_s2c?: number;
  close_reason?: string;
  application_protocol: string;
  alert_count: number;
}

export interface ProtocolLog {
  id: string;
  probe?: string;
  vlan?: number; // 0 when untagged, absent when not known
  ts_ns: number;
  community_id: string;
  protocol: string;
  transport: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  summary: string;
  fields: Record<string, unknown> | null;
}

export interface Alert {
  id: string;
  probe?: string;
  vlan?: number; // 0 when untagged, absent when not known
  ts_ns: number;
  community_id: string;
  source: string;
  type: string;
  signature_id: number;
  signature: string;
  category: string;
  severity: Severity;
  severity_num: number;
  transport: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  app_proto?: string;
  action?: string;
  detail?: string;
  forwarded_for?: string;
}

export interface FlowDetail {
  flow: Flow;
  protocols: ProtocolLog[];
  protocols_total: number;
  alerts: Alert[];
}

export interface LiveMetrics {
  bps: number;
  pps: number;
  active_flows: number;
  total_flows: number;
  dropped_packets: number;
  drop_rate: number;
  capture_cores: number;
  alerts_total: number;
  alerts_by_severity: Record<Severity, number>;
}

export interface TimelinePoint {
  ts_ns: number;
  bps: number;
  pps: number;
  dropped_packets: number;
}

export interface ProtocolStat {
  protocol: string;
  flows: number;
  bytes: number;
  packets: number;
}

export interface Overview {
  window: string;
  generated_at_ns: number;
  metrics: LiveMetrics;
  timeline: TimelinePoint[];
  protocols: ProtocolStat[];
  recent_alerts: Alert[];
  top_flows: Flow[];
  error?: string;
}

export interface PageResult<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface AlertPageResult extends PageResult<Alert> {
  severity_counts: Record<Severity, number>;
}

export interface HealthStatus {
  status: string;
  backend: string;
  assets_enabled?: boolean;
  managed_probe?: boolean;
  error?: string;
}
