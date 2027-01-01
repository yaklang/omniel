// Package schema defines the normalized log tables Omniel stores and maps
// shark protocol events and pipeline flow records onto them.
//
// Every row embeds Meta: ts (Unix nanoseconds, UTC), the Community ID v1 of
// the connection and the endpoints of the message the row describes (the
// request sender for request/response rows). Row structs are the schema:
// the `ch` tag names the column, the optional `type` tag overrides the
// ClickHouse type otherwise derived from the Go type.
package schema

import (
	"net/netip"
	"time"
)

// Meta is the column set shared by every table.
type Meta struct {
	TS          time.Time  `ch:"ts"`
	CommunityID string     `ch:"community_id"`
	SrcIP       netip.Addr `ch:"src_ip"`
	SrcPort     uint16     `ch:"src_port"`
	DstIP       netip.Addr `ch:"dst_ip"`
	DstPort     uint16     `ch:"dst_port"`
	Transport   string     `ch:"transport" type:"LowCardinality(String)"`
	// Encapsulation is pipeline.Encapsulation of the message; empty when
	// not known.
	Encapsulation string `ch:"encapsulation" type:"LowCardinality(String)"`
}

// Row is one normalized log record.
type Row interface {
	Table() string
	meta() *Meta
}

func (m *Meta) meta() *Meta { return m }

// Table describes storage layout for one row type. SortKey lists the
// columns placed between the hourly time bucket and ts in the sorting key;
// Indexes are data-skipping bloom filters.
type Table struct {
	Name    string
	Row     Row
	SortKey []string
	Indexes []string
}

// Tables lists every table in creation order.
var Tables = []Table{
	{"conn", &Conn{}, []string{"src_ip", "dst_ip"}, []string{"community_id", "dst_port"}},
	{"http", &HTTP{}, []string{"host"}, []string{"community_id", "src_ip", "dst_ip", "uri"}},
	{"dns", &DNS{}, []string{"query"}, []string{"community_id", "src_ip", "answers"}},
	{"tls", &TLS{}, []string{"sni"}, []string{"community_id", "src_ip", "dst_ip", "ja3", "ja4", "cert_sha256"}},
	{"ssh", &SSH{}, []string{"src_ip", "dst_ip"}, []string{"community_id", "client", "server"}},
	{"smb", &SMB{}, []string{"src_ip", "dst_ip"}, []string{"community_id", "resource"}},
	{"kerberos", &Kerberos{}, []string{"client"}, []string{"community_id", "src_ip", "service"}},
	{"ntlm", &NTLM{}, []string{"src_ip", "dst_ip"}, []string{"community_id", "domain"}},
	{"ldap", &LDAP{}, []string{"src_ip", "dst_ip"}, []string{"community_id", "object"}},
	{"mysql", &MySQL{}, []string{"src_ip", "dst_ip"}, []string{"community_id"}},
	{"postgresql", &PostgreSQL{}, []string{"src_ip", "dst_ip"}, []string{"community_id", "user"}},
	{"modbus", &Modbus{}, []string{"src_ip", "dst_ip"}, []string{"community_id"}},
	{"dnp3", &DNP3{}, []string{"src_ip", "dst_ip"}, []string{"community_id"}},
	{"s7comm", &S7Comm{}, []string{"src_ip", "dst_ip"}, []string{"community_id"}},
	{"iec104", &IEC104{}, []string{"src_ip", "dst_ip"}, []string{"community_id"}},
	{"alerts", &Alert{}, []string{"severity", "signature_id"}, []string{"community_id", "src_ip", "dst_ip"}},
	{"quic", &QUIC{}, []string{"sni"}, []string{"community_id", "src_ip", "dst_ip", "ja4"}},
	{"dhcp", &DHCP{}, []string{"client_mac"}, []string{"community_id", "hostname", "assigned_ip"}},
	{"local_names", &LocalName{}, []string{"protocol", "query"}, []string{"community_id", "src_ip", "names"}},
	{"dcerpc", &DCERPC{}, []string{"src_ip", "dst_ip"}, []string{"community_id", "interface"}},
	{"arp", &ARP{}, []string{"src_ip"}, []string{"sender_mac", "dst_ip"}},
	{"protocol_events", &ProtocolEvent{}, []string{"protocol", "src_ip"}, []string{"community_id", "dst_ip"}},
}

// Conn is the closed-flow summary (pipeline.FlowRecord). ts is the first
// packet; src is the endpoint that sent it. Byte counts include IP headers.
type Conn struct {
	Meta
	DurationNs  int64  `ch:"duration_ns"`
	VLAN        uint16 `ch:"vlan"`
	OrigPkts    uint64 `ch:"orig_pkts"`
	RespPkts    uint64 `ch:"resp_pkts"`
	OrigBytes   uint64 `ch:"orig_bytes"`
	RespBytes   uint64 `ch:"resp_bytes"`
	OrigFlags   uint8  `ch:"orig_flags"`
	RespFlags   uint8  `ch:"resp_flags"`
	CloseReason string `ch:"close_reason" type:"LowCardinality(String)"`
	AppProto    string `ch:"app_proto" type:"LowCardinality(String)"`
}

// HTTP is one request/response transaction; either half may be missing.
type HTTP struct {
	Meta
	Method          string `ch:"method" type:"LowCardinality(String)"`
	Host            string `ch:"host"`
	URI             string `ch:"uri"`
	Version         string `ch:"version" type:"LowCardinality(String)"`
	UserAgent       string `ch:"user_agent"`
	Referrer        string `ch:"referrer"`
	ReqContentType  string `ch:"req_content_type" type:"LowCardinality(String)"`
	ReqBodyLen      uint64 `ch:"req_body_len"`
	StatusCode      uint16 `ch:"status_code"`
	StatusMsg       string `ch:"status_msg" type:"LowCardinality(String)"`
	RespContentType string `ch:"resp_content_type" type:"LowCardinality(String)"`
	RespBodyLen     uint64 `ch:"resp_body_len"`
	Server          string `ch:"server" type:"LowCardinality(String)"`
	Location        string `ch:"location"`
	LatencyNs       int64  `ch:"latency_ns"`
	ForwardedFor    string `ch:"forwarded_for"` // last X-Forwarded-For address, "" when absent or not an address
}

// DNS is one query and its response; either half may be missing.
type DNS struct {
	Meta
	TransID     uint16   `ch:"trans_id"`
	Query       string   `ch:"query"`
	QClass      uint16   `ch:"qclass"`
	QType       uint16   `ch:"qtype"`
	Opcode      uint8    `ch:"opcode"`
	RCode       uint8    `ch:"rcode"`
	AA          bool     `ch:"aa"`
	TC          bool     `ch:"tc"`
	RD          bool     `ch:"rd"`
	RA          bool     `ch:"ra"`
	Answered    bool     `ch:"answered"`
	Answers     []string `ch:"answers"`
	AnswerTypes []uint16 `ch:"answer_types"`
	TTLs        []uint32 `ch:"ttls"`
	RTTNs       int64    `ch:"rtt_ns"`
}

// TLS is one cleartext handshake: ClientHello through the first
// non-handshake record. ALPN is the negotiated protocol, empty for TLS 1.3
// where it travels in the encrypted extensions; ALPNOffered is the
// ClientHello's list.
type TLS struct {
	Meta
	ClientVersion uint16    `ch:"client_version"`
	Version       uint16    `ch:"version"`
	Cipher        uint16    `ch:"cipher"`
	SNI           string    `ch:"sni"`
	ALPN          string    `ch:"alpn" type:"LowCardinality(String)"`
	ALPNOffered   []string  `ch:"alpn_offered"`
	JA3           string    `ch:"ja3"`
	JA3S          string    `ch:"ja3s"`
	JA4           string    `ch:"ja4"`
	Subject       string    `ch:"subject"`
	Issuer        string    `ch:"issuer"`
	Serial        string    `ch:"serial"`
	CertSHA256    string    `ch:"cert_sha256"`
	NotBefore     time.Time `ch:"not_before" type:"DateTime('UTC')"`
	NotAfter      time.Time `ch:"not_after" type:"DateTime('UTC')"`
	SAN           []string  `ch:"san"`
	ChainLen      uint8     `ch:"chain_len"`
	Established   bool      `ch:"established"`
}

// SSH is one connection's cleartext negotiation.
type SSH struct {
	Meta
	Client     string `ch:"client"`
	Server     string `ch:"server"`
	KexAlg     string `ch:"kex_alg" type:"LowCardinality(String)"`
	HostKeyAlg string `ch:"host_key_alg" type:"LowCardinality(String)"`
	CipherC2S  string `ch:"cipher_c2s" type:"LowCardinality(String)"`
	CipherS2C  string `ch:"cipher_s2c" type:"LowCardinality(String)"`
	MACC2S     string `ch:"mac_c2s" type:"LowCardinality(String)"`
	MACS2C     string `ch:"mac_s2c" type:"LowCardinality(String)"`
	HostKeyFP  string `ch:"host_key_fp"`
}

// SMB is one SMB1/SMB2 message.
type SMB struct {
	Meta
	Version    string `ch:"version" type:"LowCardinality(String)"`
	Command    string `ch:"command" type:"LowCardinality(String)"`
	Operation  string `ch:"operation" type:"LowCardinality(String)"`
	IsResponse bool   `ch:"is_response"`
	Status     string `ch:"status" type:"LowCardinality(String)"`
	MessageID  uint64 `ch:"message_id"`
	SessionID  uint64 `ch:"session_id"`
	TreeID     uint32 `ch:"tree_id"`
	Resource   string `ch:"resource"`
	FileName   string `ch:"file_name"`
	FileID     string `ch:"file_id"`
}

// Kerberos is one KDC request and its reply; either half may be missing.
type Kerberos struct {
	Meta
	Request   string  `ch:"request" type:"LowCardinality(String)"`
	Reply     string  `ch:"reply" type:"LowCardinality(String)"`
	Client    string  `ch:"client"`
	Realm     string  `ch:"realm" type:"LowCardinality(String)"`
	Service   string  `ch:"service"`
	ErrorCode int32   `ch:"error_code"`
	ReqETypes []int32 `ch:"req_etypes"`
	RepETypes []int32 `ch:"rep_etypes"`
}

// NTLM is one NTLMSSP message carried by another protocol.
type NTLM struct {
	Meta
	Carrier     string `ch:"carrier" type:"LowCardinality(String)"`
	MsgType     string `ch:"msg_type" type:"LowCardinality(String)"`
	Domain      string `ch:"domain"`
	User        string `ch:"user"`
	Workstation string `ch:"workstation"`
	TargetName  string `ch:"target_name"`
	Challenge   string `ch:"challenge"`
	Flags       uint32 `ch:"flags"`
}

// LDAP is one operation: a request and its final response.
type LDAP struct {
	Meta
	MessageID  uint64 `ch:"message_id"`
	Opcode     string `ch:"opcode" type:"LowCardinality(String)"`
	Object     string `ch:"object"`
	Scope      int8   `ch:"scope"`
	SASLMech   string `ch:"sasl_mech" type:"LowCardinality(String)"`
	Filter     string `ch:"filter"`
	ResultCode int32  `ch:"result_code"`
	Diagnostic string `ch:"diagnostic"`
	Entries    uint32 `ch:"entries"`
}

// MySQL is one command (or the login) and its response.
type MySQL struct {
	Meta
	Command       string `ch:"command" type:"LowCardinality(String)"`
	Arg           string `ch:"arg"`
	ServerVersion string `ch:"server_version" type:"LowCardinality(String)"`
	Success       bool   `ch:"success"`
	ErrorCode     uint16 `ch:"error_code"`
	ErrorMsg      string `ch:"error_msg"`
	Rows          uint64 `ch:"rows"`
	AffectedRows  uint64 `ch:"affected_rows"`
}

// PostgreSQL is the startup or one query: message is its first frontend
// message, statement the prepared statement it parses or binds, command
// the last command tag, rows the sum of the tags' counts.
type PostgreSQL struct {
	Meta
	Message     string `ch:"message" type:"LowCardinality(String)"`
	Query       string `ch:"query"`
	User        string `ch:"user"`
	Database    string `ch:"database"`
	Application string `ch:"application" type:"LowCardinality(String)"`
	AuthMethod  string `ch:"auth_method" type:"LowCardinality(String)"`
	Statement   string `ch:"statement"`
	Command     string `ch:"command"`
	Rows        uint64 `ch:"rows"`
	ErrorCode   string `ch:"error_code" type:"LowCardinality(String)"`
	ErrorMsg    string `ch:"error_msg"`
}

// Modbus is one request and its response.
type Modbus struct {
	Meta
	TransID       uint16 `ch:"trans_id"`
	UnitID        uint8  `ch:"unit_id"`
	Func          uint8  `ch:"func"`
	Address       uint16 `ch:"address"`
	Quantity      uint16 `ch:"quantity"`
	Exception     bool   `ch:"exception"`
	ExceptionCode uint8  `ch:"exception_code"`
	Answered      bool   `ch:"answered"`
}

// DNP3 is one link-layer frame. Application columns are set when the frame
// completes an application fragment.
type DNP3 struct {
	Meta
	SrcAddr     uint16 `ch:"src_addr"`
	DstAddr     uint16 `ch:"dst_addr"`
	LinkControl uint8  `ch:"link_control"`
	AppControl  uint8  `ch:"app_control"`
	Function    string `ch:"function" type:"LowCardinality(String)"`
	Role        string `ch:"role" type:"LowCardinality(String)"`
	InReplyTo   string `ch:"in_reply_to" type:"LowCardinality(String)"`
	IIN1        uint8  `ch:"iin1"`
	IIN2        uint8  `ch:"iin2"`
}

// S7Comm is one TPKT/COTP PDU.
type S7Comm struct {
	Meta
	COTPType   uint8  `ch:"cotp_type"`
	ROSCTR     uint8  `ch:"rosctr"`
	Func       uint8  `ch:"func"`
	PDURef     uint16 `ch:"pdu_ref"`
	ErrorClass uint8  `ch:"error_class"`
	ErrorCode  uint8  `ch:"error_code"`
}

// IEC104 is one APDU.
type IEC104 struct {
	Meta
	APCI       string `ch:"apci" type:"LowCardinality(String)"`
	TypeID     uint8  `ch:"type_id"`
	COT        uint8  `ch:"cot"`
	CommonAddr uint16 `ch:"common_addr"`
}

// Alert is one detection (detect.Alert). Endpoints are :: when the source
// reported none.
type Alert struct {
	Meta
	Source      string `ch:"source" type:"LowCardinality(String)"`
	Type        string `ch:"type" type:"LowCardinality(String)"`
	SignatureID uint64 `ch:"signature_id"`
	Signature   string `ch:"signature"`
	Category    string `ch:"category" type:"LowCardinality(String)"`
	Severity    uint8  `ch:"severity"`
	AppProto    string `ch:"app_proto" type:"LowCardinality(String)"`
	Action      string `ch:"action" type:"LowCardinality(String)"`
	Detail      string `ch:"detail"`
	XFF         string `ch:"forwarded_for"`
}

func (*Conn) Table() string       { return "conn" }
func (*HTTP) Table() string       { return "http" }
func (*DNS) Table() string        { return "dns" }
func (*TLS) Table() string        { return "tls" }
func (*SSH) Table() string        { return "ssh" }
func (*SMB) Table() string        { return "smb" }
func (*Kerberos) Table() string   { return "kerberos" }
func (*NTLM) Table() string       { return "ntlm" }
func (*LDAP) Table() string       { return "ldap" }
func (*MySQL) Table() string      { return "mysql" }
func (*PostgreSQL) Table() string { return "postgresql" }
func (*Modbus) Table() string     { return "modbus" }
func (*DNP3) Table() string       { return "dnp3" }
func (*S7Comm) Table() string     { return "s7comm" }
func (*IEC104) Table() string     { return "iec104" }
func (*Alert) Table() string      { return "alerts" }
