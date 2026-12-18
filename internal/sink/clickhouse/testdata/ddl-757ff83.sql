-- omniel 757ff83 (first ClickHouse schema), database omniel, ttl_days 30.

CREATE TABLE IF NOT EXISTS omniel.conn (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  duration_ns Int64 CODEC(ZSTD(1)),
  vlan UInt16 CODEC(ZSTD(1)),
  orig_pkts UInt64 CODEC(ZSTD(1)),
  resp_pkts UInt64 CODEC(ZSTD(1)),
  orig_bytes UInt64 CODEC(ZSTD(1)),
  resp_bytes UInt64 CODEC(ZSTD(1)),
  orig_flags UInt8 CODEC(ZSTD(1)),
  resp_flags UInt8 CODEC(ZSTD(1)),
  close_reason LowCardinality(String) CODEC(ZSTD(1)),
  app_proto LowCardinality(String) CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_dst_port dst_port TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.http (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  method LowCardinality(String) CODEC(ZSTD(1)),
  host String CODEC(ZSTD(1)),
  uri String CODEC(ZSTD(1)),
  version LowCardinality(String) CODEC(ZSTD(1)),
  user_agent String CODEC(ZSTD(1)),
  referrer String CODEC(ZSTD(1)),
  req_content_type LowCardinality(String) CODEC(ZSTD(1)),
  req_body_len UInt64 CODEC(ZSTD(1)),
  status_code UInt16 CODEC(ZSTD(1)),
  status_msg LowCardinality(String) CODEC(ZSTD(1)),
  resp_content_type LowCardinality(String) CODEC(ZSTD(1)),
  resp_body_len UInt64 CODEC(ZSTD(1)),
  server LowCardinality(String) CODEC(ZSTD(1)),
  location String CODEC(ZSTD(1)),
  latency_ns Int64 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_uri uri TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), host, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.dns (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  trans_id UInt16 CODEC(ZSTD(1)),
  query String CODEC(ZSTD(1)),
  qclass UInt16 CODEC(ZSTD(1)),
  qtype UInt16 CODEC(ZSTD(1)),
  opcode UInt8 CODEC(ZSTD(1)),
  rcode UInt8 CODEC(ZSTD(1)),
  aa Bool CODEC(ZSTD(1)),
  tc Bool CODEC(ZSTD(1)),
  rd Bool CODEC(ZSTD(1)),
  ra Bool CODEC(ZSTD(1)),
  answered Bool CODEC(ZSTD(1)),
  answers Array(String) CODEC(ZSTD(1)),
  answer_types Array(UInt16) CODEC(ZSTD(1)),
  ttls Array(UInt32) CODEC(ZSTD(1)),
  rtt_ns Int64 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_answers answers TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), query, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.tls (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  client_version UInt16 CODEC(ZSTD(1)),
  version UInt16 CODEC(ZSTD(1)),
  cipher UInt16 CODEC(ZSTD(1)),
  sni String CODEC(ZSTD(1)),
  alpn Array(String) CODEC(ZSTD(1)),
  ja3 String CODEC(ZSTD(1)),
  ja3s String CODEC(ZSTD(1)),
  ja4 String CODEC(ZSTD(1)),
  subject String CODEC(ZSTD(1)),
  issuer String CODEC(ZSTD(1)),
  serial String CODEC(ZSTD(1)),
  cert_sha256 String CODEC(ZSTD(1)),
  not_before DateTime('UTC') CODEC(ZSTD(1)),
  not_after DateTime('UTC') CODEC(ZSTD(1)),
  san Array(String) CODEC(ZSTD(1)),
  chain_len UInt8 CODEC(ZSTD(1)),
  established Bool CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_ja3 ja3 TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_ja4 ja4 TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_cert_sha256 cert_sha256 TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), sni, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.ssh (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  client String CODEC(ZSTD(1)),
  server String CODEC(ZSTD(1)),
  kex_alg LowCardinality(String) CODEC(ZSTD(1)),
  host_key_alg LowCardinality(String) CODEC(ZSTD(1)),
  cipher_c2s LowCardinality(String) CODEC(ZSTD(1)),
  cipher_s2c LowCardinality(String) CODEC(ZSTD(1)),
  mac_c2s LowCardinality(String) CODEC(ZSTD(1)),
  mac_s2c LowCardinality(String) CODEC(ZSTD(1)),
  host_key_fp String CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_client client TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_server server TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.smb (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  version LowCardinality(String) CODEC(ZSTD(1)),
  command LowCardinality(String) CODEC(ZSTD(1)),
  operation LowCardinality(String) CODEC(ZSTD(1)),
  is_response Bool CODEC(ZSTD(1)),
  status LowCardinality(String) CODEC(ZSTD(1)),
  message_id UInt64 CODEC(ZSTD(1)),
  session_id UInt64 CODEC(ZSTD(1)),
  tree_id UInt32 CODEC(ZSTD(1)),
  resource String CODEC(ZSTD(1)),
  file_name String CODEC(ZSTD(1)),
  file_id String CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_resource resource TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.kerberos (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  request LowCardinality(String) CODEC(ZSTD(1)),
  reply LowCardinality(String) CODEC(ZSTD(1)),
  client String CODEC(ZSTD(1)),
  realm LowCardinality(String) CODEC(ZSTD(1)),
  service String CODEC(ZSTD(1)),
  error_code Int32 CODEC(ZSTD(1)),
  req_etypes Array(Int32) CODEC(ZSTD(1)),
  rep_etypes Array(Int32) CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_service service TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), client, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.ntlm (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  carrier LowCardinality(String) CODEC(ZSTD(1)),
  msg_type LowCardinality(String) CODEC(ZSTD(1)),
  domain String CODEC(ZSTD(1)),
  user String CODEC(ZSTD(1)),
  workstation String CODEC(ZSTD(1)),
  target_name String CODEC(ZSTD(1)),
  challenge String CODEC(ZSTD(1)),
  flags UInt32 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_domain domain TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.ldap (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  message_id UInt64 CODEC(ZSTD(1)),
  opcode LowCardinality(String) CODEC(ZSTD(1)),
  object String CODEC(ZSTD(1)),
  scope Int8 CODEC(ZSTD(1)),
  sasl_mech LowCardinality(String) CODEC(ZSTD(1)),
  result_code Int32 CODEC(ZSTD(1)),
  diagnostic String CODEC(ZSTD(1)),
  entries UInt32 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_object object TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.mysql (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  command LowCardinality(String) CODEC(ZSTD(1)),
  arg String CODEC(ZSTD(1)),
  server_version LowCardinality(String) CODEC(ZSTD(1)),
  success Bool CODEC(ZSTD(1)),
  error_code UInt16 CODEC(ZSTD(1)),
  rows UInt64 CODEC(ZSTD(1)),
  affected_rows UInt64 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.postgresql (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  message LowCardinality(String) CODEC(ZSTD(1)),
  user String CODEC(ZSTD(1)),
  database String CODEC(ZSTD(1)),
  application LowCardinality(String) CODEC(ZSTD(1)),
  auth_method LowCardinality(String) CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX idx_user user TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.modbus (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  trans_id UInt16 CODEC(ZSTD(1)),
  unit_id UInt8 CODEC(ZSTD(1)),
  func UInt8 CODEC(ZSTD(1)),
  exception Bool CODEC(ZSTD(1)),
  answered Bool CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.dnp3 (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  src_addr UInt16 CODEC(ZSTD(1)),
  dst_addr UInt16 CODEC(ZSTD(1)),
  link_control UInt8 CODEC(ZSTD(1)),
  app_control UInt8 CODEC(ZSTD(1)),
  func UInt8 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.s7comm (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  cotp_type UInt8 CODEC(ZSTD(1)),
  rosctr UInt8 CODEC(ZSTD(1)),
  func UInt8 CODEC(ZSTD(1)),
  pdu_ref UInt16 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS omniel.iec104 (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  apci LowCardinality(String) CODEC(ZSTD(1)),
  type_id UInt8 CODEC(ZSTD(1)),
  cot UInt8 CODEC(ZSTD(1)),
  common_addr UInt16 CODEC(ZSTD(1)),
  INDEX idx_community_id community_id TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), src_ip, dst_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

