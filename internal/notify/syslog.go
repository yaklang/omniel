package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yaklang/omniel/internal/detect"
)

const (
	syslogSDID       = "omniel@32473"
	syslogTimeLayout = "2006-01-02T15:04:05.000000Z"
	maxUDPMessage    = 60000
)

type syslogSender struct {
	network  string
	address  string
	facility int
	appName  string
	hostname string
	procID   string
	framing  string
	dialer   net.Dialer
	conn     net.Conn
}

func newSyslogSender(cfg ChannelConfig) *syslogSender {
	network := strings.ToLower(strings.TrimSpace(cfg.Network))
	if network == "" {
		network = "udp"
	}
	facility := DefaultSyslogFac
	if cfg.Facility != nil {
		facility = *cfg.Facility
	}
	appName := sanitizeSyslogToken(cfg.AppName, 48)
	if appName == "-" {
		appName = DefaultSyslogApp
	}
	hostname := cfg.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	hostname = sanitizeSyslogToken(hostname, 255)

	framing := strings.ToLower(strings.TrimSpace(cfg.Framing))
	if framing == "" {
		framing = "newline"
	}

	return &syslogSender{
		network:  network,
		address:  cfg.Address,
		facility: facility,
		appName:  appName,
		hostname: hostname,
		procID:   strconv.Itoa(os.Getpid()),
		framing:  framing,
	}
}

func (s *syslogSender) Send(ctx context.Context, n Notification) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	msg := s.formatRFC5424(n)
	if s.network == "udp" && len(msg) > maxUDPMessage {
		msg = msg[:maxUDPMessage]
	}
	var wire []byte
	switch {
	case s.network == "tcp" && s.framing == "octet":
		wire = []byte(strconv.Itoa(len(msg)) + " " + msg)
	case s.network == "tcp":
		wire = []byte(msg + "\n")
	default:
		wire = []byte(msg)
	}

	if s.conn != nil && s.network == "tcp" && !tcpConnAlive(s.conn) {
		_ = s.conn.Close()
		s.conn = nil
	}
	if s.conn == nil {
		c, err := s.dialer.DialContext(ctx, s.network, s.address)
		if err != nil {
			return err
		}
		s.conn = c
	}
	conn := s.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.SetWriteDeadline(time.Now()) })
	err := writeAll(conn, wire)
	// Once ctx is done the connection's write deadline has passed or is
	// about to, so it cannot carry another message.
	if !stop() || err != nil {
		_ = conn.Close()
		s.conn = nil
	}
	return err
}

func (s *syslogSender) Close() error {
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

func (s *syslogSender) formatRFC5424(n Notification) string {
	a := n.Alert
	pri := s.facility*8 + syslogSeverity(a.Severity)
	ts := notificationTime(n).Format(syslogTimeLayout)
	msgID := sanitizeSyslogToken(a.Type, 32)

	var sd strings.Builder
	sd.WriteByte('[')
	sd.WriteString(syslogSDID)
	appendSDParam(&sd, "source", fallback(a.Source, "unknown"))
	appendSDParam(&sd, "severity", severityTitle(a.Severity))
	appendSDParam(&sd, "count", strconv.Itoa(maxInt(n.Count, 1)))
	if a.SignatureID != 0 {
		appendSDParam(&sd, "sig_id", strconv.FormatUint(a.SignatureID, 10))
	}
	if a.Category != "" {
		appendSDParam(&sd, "category", a.Category)
	}
	if a.CommunityID != "" {
		appendSDParam(&sd, "community_id", a.CommunityID)
	}
	if a.SrcIP != "" {
		appendSDParam(&sd, "src", formatEndpoint(a.SrcIP, a.SrcPort))
	}
	if a.XFF != "" {
		appendSDParam(&sd, "forwarded_for", truncateRunes(a.XFF, maxDetailRunes))
	}
	if a.DstIP != "" {
		appendSDParam(&sd, "dst", formatEndpoint(a.DstIP, a.DstPort))
	}
	if proto := formatProto(a.Transport, a.AppProto); proto != "-" {
		appendSDParam(&sd, "proto", proto)
	}
	if a.Action != "" {
		appendSDParam(&sd, "action", a.Action)
	}
	sd.WriteByte(']')

	var text strings.Builder
	text.WriteString(sanitizeSyslogMsg(fallback(a.Signature, "Omniel alert")))
	text.WriteString(" src=")
	text.WriteString(formatEndpoint(a.SrcIP, a.SrcPort))
	text.WriteString(" dst=")
	text.WriteString(formatEndpoint(a.DstIP, a.DstPort))
	if n.Count > 1 {
		text.WriteString(" count=")
		text.WriteString(strconv.Itoa(n.Count))
	}
	if a.Detail != "" {
		text.WriteString(" detail=")
		text.WriteString(sanitizeSyslogMsg(truncateRunes(a.Detail, maxDetailRunes)))
	}

	return fmt.Sprintf("<%d>1 %s %s %s %s %s %s %s",
		pri, ts, s.hostname, s.appName, s.procID, msgID, sd.String(), text.String())
}

// syslogSeverity maps detect severities onto RFC 5424 severity codes.
func syslogSeverity(sev uint8) int {
	switch sev {
	case detect.SeverityHigh:
		return 2 // Critical
	case detect.SeverityMedium:
		return 4 // Warning
	case detect.SeverityLow:
		return 6 // Informational
	default:
		return 5 // Notice
	}
}

// sanitizeSyslogToken restricts a HEADER field to RFC 5424 PRINTUSASCII (33..126).
func sanitizeSyslogToken(s string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c >= 33 && c <= 126 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// appendSDParam escapes \, ", and ] per RFC 5424 section 6.3.3.
func appendSDParam(b *strings.Builder, name, val string) {
	b.WriteByte(' ')
	b.WriteString(name)
	b.WriteString(`="`)
	for _, r := range val {
		switch r {
		case '\\', '"', ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\r', '\n', '\t':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

func sanitizeSyslogMsg(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, s)
}

func writeAll(c net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := c.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// tcpConnAlive performs a non-blocking read probe to detect a peer-closed
// (CLOSE_WAIT / RST) TCP connection before writing to it.
func tcpConnAlive(c net.Conn) bool {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return true
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return true
	}
	alive := true
	_ = raw.Read(func(fd uintptr) bool {
		var buf [1]byte
		n, err := syscall.Read(int(fd), buf[:])
		switch {
		case n == 0 && err == nil:
			alive = false
		case err != nil && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EWOULDBLOCK):
			alive = false
		}
		return true
	})
	return alive
}
