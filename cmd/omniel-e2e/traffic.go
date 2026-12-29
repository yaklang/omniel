package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/crypto/ssh"
)

// The sample: one workstation talking to servers on the lab network, plus
// an indicator domain and address the intel feed lists. Every flow is
// built to trigger a specific table, rule or match the checks expect.
var (
	workstation = netip.MustParseAddr("10.77.0.10")
	dnsServer   = netip.MustParseAddr("10.77.1.53")
	webServer   = netip.MustParseAddr("10.77.1.80")
	tlsServer   = netip.MustParseAddr("10.77.1.43")
	sshServer   = netip.MustParseAddr("10.77.1.22")
	ftpServer   = netip.MustParseAddr("10.77.1.21")
	plc         = netip.MustParseAddr("10.77.2.10")
	rtu         = netip.MustParseAddr("10.77.2.20")
	bacnetRtr   = netip.MustParseAddr("10.77.2.30")
	dbServer    = netip.MustParseAddr("10.77.1.54")
	dhcpServer  = netip.MustParseAddr("10.77.1.1")
	iocAddr     = netip.MustParseAddr("198.51.100.66")
)

const (
	iocDomain    = "c2.e2e-ioc.test"
	webHost      = "intranet.e2e.test"
	tlsSNI       = "portal.e2e.test"
	oddSNI       = "odd.e2e.test"
	oddPort      = 4444
	dhcpHostname = "E2E-WS01"
	dhcpFQDN     = "E2E-WS01.corp.example"
	plcVendor    = "Acme Automation"
	// longLabel makes the DNS tunnel rule fire (labels over 50 bytes).
	longLabel = "aGVsbG8tdGhpcy1pcy1hLXZlcnktbG9uZy1sYWJlbC1mb3ItdHVubmVsaW5n"
)

type seg struct {
	fromClient bool
	data       []byte
}

type endpoint struct {
	ip   netip.Addr
	port uint16
}

// sampleFlow names one generated flow so the checks can find it.
type sampleFlow struct {
	name      string
	transport string
	cli, srv  endpoint
	packets   int
}

type sample struct {
	frames [][]byte
	flows  []sampleFlow
	ts     time.Time
	port   uint16 // next client port
}

// writeSample builds the sample and writes it as a pcap file.
func writeSample(path string) ([]sampleFlow, error) {
	s, err := buildSample()
	if err != nil {
		return nil, err
	}
	return s.flows, s.write(path)
}

func (s *sample) write(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		f.Close()
		return err
	}
	ts := s.ts
	for _, fr := range s.frames {
		ts = ts.Add(time.Millisecond)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(fr), Length: len(fr)}, fr); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

func buildSample() (*sample, error) {
	s := &sample{ts: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), port: 50000}
	dnsAnswers := map[string]netip.Addr{webHost: webServer, tlsSNI: tlsServer, iocDomain: iocAddr}
	for _, name := range []string{webHost, tlsSNI, iocDomain} {
		s.dns("dns "+name, name, dnsAnswers[name])
	}
	s.dns("dns tunnel", longLabel+".t.e2e.test", netip.Addr{})

	s.tcp("http basic auth", endpoint{webServer, 80}, []seg{
		{true, []byte("GET /reports/q4.html HTTP/1.1\r\nHost: " + webHost + "\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n" +
			"Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("alice:Winter2026!")) + "\r\n\r\n")},
		{false, httpResponse("text/html", "<html><body>Q4 report</body></html>")},
	})
	s.tcp("http ioc", endpoint{iocAddr, 8080}, []seg{
		{true, []byte("GET /beacon?id=42 HTTP/1.1\r\nHost: " + iocDomain + ":8080\r\nUser-Agent: curl/8.5.0\r\n\r\n")},
		{false, httpResponse("application/octet-stream", "sleep=60")},
	})

	for _, t := range []struct {
		name string
		srv  endpoint
		sni  string
		max  uint16
	}{
		{"tls", endpoint{tlsServer, 443}, tlsSNI, tls.VersionTLS13},
		{"tls odd port", endpoint{tlsServer, oddPort}, oddSNI, tls.VersionTLS12},
	} {
		segs, err := tlsSession(t.sni, t.max)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.name, err)
		}
		s.tcp(t.name, t.srv, segs)
	}

	segs, err := sshSession()
	if err != nil {
		return nil, fmt.Errorf("ssh: %w", err)
	}
	s.tcp("ssh", endpoint{sshServer, 22}, segs)

	s.tcp("ftp", endpoint{ftpServer, 21}, []seg{
		{false, []byte("220 (vsFTPd 3.0.5)\r\n")},
		{true, []byte("USER alice\r\n")},
		{false, []byte("331 Please specify the password.\r\n")},
		{true, []byte("PASS Winter2026!\r\n")},
		{false, []byte("230 Login successful.\r\n")},
		{true, []byte("QUIT\r\n")},
		{false, []byte("221 Goodbye.\r\n")},
	})

	// Modbus/TCP: read holding registers, then write single register.
	s.tcp("modbus", endpoint{plc, 502}, []seg{
		{true, []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0x10, 0, 2}},
		{false, []byte{0, 1, 0, 0, 0, 7, 1, 3, 4, 0, 0x2a, 0, 0x2b}},
		{true, []byte{0, 2, 0, 0, 0, 6, 1, 6, 0, 0x10, 0, 0xff}},
		{false, []byte{0, 2, 0, 0, 0, 6, 1, 6, 0, 0x10, 0, 0xff}},
		// Read Device Identification (FC 43 / MEI 14), basic objects.
		{true, []byte{0, 3, 0, 0, 0, 5, 1, 0x2b, 0x0e, 1, 0}},
		{false, concat([]byte{0, 3, 0, 0, 0, byte(26 + len(plcVendor)), 1, 0x2b, 0x0e, 1, 1, 0, 0, 3, 0, byte(len(plcVendor))}, []byte(plcVendor),
			[]byte{1, 8}, []byte("PLC-9000"), []byte{2, 4}, []byte("V2.1"))},
	})

	// IEC 60870-5-104: STARTDT, then a general interrogation.
	s.tcp("iec104", endpoint{rtu, 2404}, []seg{
		{true, []byte{0x68, 4, 7, 0, 0, 0}},
		{false, []byte{0x68, 4, 0x0b, 0, 0, 0}},
		{true, []byte{0x68, 0x0e, 0, 0, 0, 0, 100, 1, 6, 0, 1, 0, 0, 0, 0, 0x14}},
		{false, []byte{0x68, 0x0e, 0, 0, 2, 0, 100, 1, 7, 0, 1, 0, 0, 0, 0, 0x14}},
	})

	// A BACnet/IP router in front of MS/TP network 3, payloads of frames
	// 625, 626, 636 and 287 of icsnpp-bacnet bacnet_services.pcap: device
	// 29 (MAC 1d) answers ReadProperty, device 108 (MAC 6c) sends I-Am.
	s.udp("bacnet routed", endpoint{bacnetRtr, 47808}, []seg{
		{true, unhex("810a001601240003011dff0203900c0c0200001d194d")},
		{false, unhex("810a001e01080003011d30900c0c0200001d194d3e75060031313245313f")},
		{false, unhex("810a002101080003011d30950c0c0200001d19463e75090053595343204d4c583f")},
		{false, unhex("810b001c0128ffff000003016cfe1000c40200006c2201e09100212a")},
	})

	s.tcp("postgresql", endpoint{dbServer, 5432}, []seg{
		{true, pgStartup("erp_app", "erp")},
		{false, concat(pgMsg('R', []byte{0, 0, 0, 0}), pgMsg('S', []byte("server_version\x0016.4\x00")), pgMsg('Z', []byte("I")))},
		{true, pgMsg('Q', []byte("SELECT name FROM customers WHERE id = 7\x00"))},
		{false, concat(pgMsg('T', pgRowDescription("name")), pgMsg('D', []byte{0, 1, 0, 0, 0, 4, 'A', 'c', 'm', 'e'}),
			pgMsg('C', []byte("SELECT 1\x00")), pgMsg('Z', []byte("I")))},
	})

	s.icmpEcho("icmp", webServer)
	s.arp(webServer)
	s.dhcp(dhcpServer)
	return s, nil
}

// arp emits the workstation asking for srv and srv's reply.
func (s *sample) arp(srv netip.Addr) {
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	for _, a := range []*layers.ARP{
		{Operation: layers.ARPRequest, SourceHwAddress: mac(workstation), SourceProtAddress: workstation.AsSlice(), DstHwAddress: make([]byte, 6), DstProtAddress: srv.AsSlice()},
		{Operation: layers.ARPReply, SourceHwAddress: mac(srv), SourceProtAddress: srv.AsSlice(), DstHwAddress: mac(workstation), DstProtAddress: workstation.AsSlice()},
	} {
		a.AddrType, a.Protocol, a.HwAddressSize, a.ProtAddressSize = layers.LinkTypeEthernet, layers.EthernetTypeIPv4, 6, 4
		dst := bcast
		if a.Operation == layers.ARPReply {
			dst = mac(workstation)
		}
		s.serialize(&layers.Ethernet{SrcMAC: net.HardwareAddr(a.SourceHwAddress), DstMAC: dst, EthernetType: layers.EthernetTypeARP}, a)
	}
}

// dhcp emits the workstation's REQUEST (host name, vendor class, client
// FQDN, a Windows 10 parameter request list) and the server's broadcast ACK.
func (s *sample) dhcp(srv netip.Addr) {
	bcast := netip.MustParseAddr("255.255.255.255")
	msg := func(op layers.DHCPOp, typ layers.DHCPMsgType, opts ...layers.DHCPOption) *layers.DHCPv4 {
		d := &layers.DHCPv4{Operation: op, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x2e2e2e2e,
			ClientHWAddr: mac(workstation), Flags: 0x8000}
		d.Options = append(layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(typ)})}, opts...)
		if op == layers.DHCPOpReply {
			d.YourClientIP = workstation.AsSlice()
		}
		return d
	}
	req := msg(layers.DHCPOpRequest, layers.DHCPMsgTypeRequest,
		layers.NewDHCPOption(layers.DHCPOptRequestIP, workstation.AsSlice()),
		layers.NewDHCPOption(layers.DHCPOptServerID, srv.AsSlice()),
		layers.NewDHCPOption(layers.DHCPOptHostname, []byte(dhcpHostname)),
		layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		layers.NewDHCPOption(layers.DHCPOptParamsRequest, []byte{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}),
		layers.NewDHCPOption(81, append([]byte{0, 0, 0}, dhcpFQDN...)))
	ack := msg(layers.DHCPOpReply, layers.DHCPMsgTypeAck,
		layers.NewDHCPOption(layers.DHCPOptServerID, srv.AsSlice()),
		layers.NewDHCPOption(layers.DHCPOptLeaseTime, []byte{0, 1, 0x51, 0x80}),
		layers.NewDHCPOption(layers.DHCPOptSubnetMask, []byte{255, 255, 0, 0}))
	for _, m := range []struct {
		src, dst netip.Addr
		from, to uint16
		d        *layers.DHCPv4
	}{{netip.IPv4Unspecified(), bcast, 68, 67, req}, {srv, bcast, 67, 68, ack}} {
		srcMAC := mac(workstation)
		if m.d == ack {
			srcMAC = mac(srv)
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: m.src.AsSlice(), DstIP: m.dst.AsSlice()}
		udp := &layers.UDP{SrcPort: layers.UDPPort(m.from), DstPort: layers.UDPPort(m.to)}
		udp.SetNetworkLayerForChecksum(ip)
		s.serialize(&layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, m.d)
	}
}

func httpResponse(ctype, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", ctype, len(body), body))
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func pgMsg(typ byte, body []byte) []byte {
	out := []byte{typ, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(4+len(body)))
	return append(out, body...)
}

func pgStartup(user, db string) []byte {
	body := []byte{0, 3, 0, 0}
	body = append(body, "user\x00"+user+"\x00database\x00"+db+"\x00application_name\x00psql\x00\x00"...)
	out := binary.BigEndian.AppendUint32(nil, uint32(4+len(body)))
	return append(out, body...)
}

func pgRowDescription(col string) []byte {
	b := []byte{0, 1}
	b = append(b, col+"\x00"...)
	b = binary.BigEndian.AppendUint32(b, 16384) // table OID
	b = binary.BigEndian.AppendUint16(b, 2)     // column
	b = binary.BigEndian.AppendUint32(b, 25)    // text
	b = binary.BigEndian.AppendUint16(b, 0xffff)
	b = binary.BigEndian.AppendUint32(b, 0xffffffff)
	return binary.BigEndian.AppendUint16(b, 0)
}

func mac(ip netip.Addr) net.HardwareAddr {
	a := ip.As4()
	return net.HardwareAddr{0x02, 0x4f, a[0], a[1], a[2], a[3]}
}

// ttl gives the client a Windows and the servers a Linux initial TTL, so
// the asset inventory has OS hints to show.
func ttl(ip netip.Addr) uint8 {
	if ip == workstation {
		return 128
	}
	return 64
}

func (s *sample) frame(src, dst netip.Addr, proto layers.IPProtocol, l4 gopacket.SerializableLayer, payload []byte) {
	eth := &layers.Ethernet{SrcMAC: mac(src), DstMAC: mac(dst), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: ttl(src), Protocol: proto, SrcIP: src.AsSlice(), DstIP: dst.AsSlice(), Flags: layers.IPv4DontFragment}
	if nl, ok := l4.(interface {
		SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
	}); ok {
		nl.SetNetworkLayerForChecksum(ip)
	}
	s.serialize(eth, ip, l4, gopacket.Payload(payload))
}

func (s *sample) serialize(ls ...gopacket.SerializableLayer) {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		panic(err) // fixed layer types; cannot fail
	}
	s.frames = append(s.frames, buf.Bytes())
}

func (s *sample) nextPort() uint16 {
	s.port++
	return s.port
}

// tcp emits a complete connection: handshake, the segments with ACKs and
// a FIN exchange.
func (s *sample) tcp(name string, srv endpoint, segs []seg) {
	cli := endpoint{workstation, s.nextPort()}
	start := len(s.frames)
	seq := [2]uint32{1000, 7000} // client, server
	send := func(fromClient bool, flags string, payload []byte) {
		from, to, i := cli, srv, 0
		if !fromClient {
			from, to, i = srv, cli, 1
		}
		t := &layers.TCP{SrcPort: layers.TCPPort(from.port), DstPort: layers.TCPPort(to.port), Seq: seq[i], Ack: seq[1-i], Window: 64240}
		t.SYN, t.ACK, t.PSH, t.FIN = strings.Contains(flags, "S"), strings.Contains(flags, "A"), strings.Contains(flags, "P"), strings.Contains(flags, "F")
		if t.SYN && !t.ACK {
			t.Ack = 0
		}
		s.frame(from.ip, to.ip, layers.IPProtocolTCP, t, payload)
		seq[i] += uint32(len(payload))
		if t.SYN || t.FIN {
			seq[i]++
		}
	}
	send(true, "S", nil)
	send(false, "SA", nil)
	send(true, "A", nil)
	for _, sg := range segs {
		for d := sg.data; len(d) > 0; {
			n := min(len(d), 1400)
			send(sg.fromClient, "PA", d[:n])
			d = d[n:]
		}
		send(!sg.fromClient, "A", nil)
	}
	send(true, "FA", nil)
	send(false, "FA", nil)
	send(true, "A", nil)
	s.flows = append(s.flows, sampleFlow{name, "tcp", cli, srv, len(s.frames) - start})
}

func (s *sample) udp(name string, srv endpoint, segs []seg) {
	cli := endpoint{workstation, s.nextPort()}
	for _, sg := range segs {
		from, to := cli, srv
		if !sg.fromClient {
			from, to = srv, cli
		}
		s.frame(from.ip, to.ip, layers.IPProtocolUDP, &layers.UDP{SrcPort: layers.UDPPort(from.port), DstPort: layers.UDPPort(to.port)}, sg.data)
	}
	s.flows = append(s.flows, sampleFlow{name, "udp", cli, srv, len(segs)})
}

// dns emits a query and its answer; an invalid answer means NXDOMAIN.
func (s *sample) dns(name, qname string, answer netip.Addr) {
	id := uint16(0x4000 + len(s.flows))
	q := layers.DNSQuestion{Name: []byte(qname), Type: layers.DNSTypeA, Class: layers.DNSClassIN}
	query := &layers.DNS{ID: id, RD: true, Questions: []layers.DNSQuestion{q}}
	resp := &layers.DNS{ID: id, QR: true, RD: true, RA: true, Questions: []layers.DNSQuestion{q}, ResponseCode: layers.DNSResponseCodeNXDomain}
	if answer.IsValid() {
		resp.ResponseCode = layers.DNSResponseCodeNoErr
		resp.Answers = []layers.DNSResourceRecord{{Name: []byte(qname), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 300, IP: answer.AsSlice()}}
	}
	s.udp(name, endpoint{dnsServer, 53}, []seg{{true, dnsBytes(query)}, {false, dnsBytes(resp)}})
}

func dnsBytes(m *layers.DNS) []byte {
	buf := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func (s *sample) icmpEcho(name string, dst netip.Addr) {
	payload := []byte("omniel-e2e-ping-payload-0123456789")
	for i, typ := range []uint8{layers.ICMPv4TypeEchoRequest, layers.ICMPv4TypeEchoReply} {
		src, to := workstation, dst
		if i == 1 {
			src, to = dst, workstation
		}
		s.frame(src, to, layers.IPProtocolICMPv4, &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(typ, 0), Id: 7, Seq: 1}, payload)
	}
	s.flows = append(s.flows, sampleFlow{name, "icmp", endpoint{workstation, 0}, endpoint{dst, 0}, 2})
}

// recorder keeps the bytes each side of a loopback connection writes, in
// write order, as the TCP payload of the sample.
type recorder struct {
	mu   sync.Mutex
	segs []seg
}

type recConn struct {
	net.Conn
	r          *recorder
	fromClient bool
}

func (c recConn) Write(b []byte) (int, error) {
	c.r.mu.Lock()
	c.r.segs = append(c.r.segs, seg{c.fromClient, append([]byte(nil), b...)})
	c.r.mu.Unlock()
	return c.Conn.Write(b)
}

// loopback runs server and client over a real loopback TCP connection
// and returns what they wrote. Real handshakes give the TLS and SSH
// decoders genuine fingerprints.
func loopback(server, client func(net.Conn) error) ([]seg, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	rec := &recorder{}
	errc := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		errc <- server(recConn{c, rec, false})
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	cerr := client(recConn{c, rec, true})
	serr := <-errc
	c.Close()
	if err := errors.Join(cerr, serr); err != nil {
		return nil, err
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.segs, nil
}

func tlsSession(sni string, maxVersion uint16) ([]seg, error) {
	cert, err := selfSigned(sni)
	if err != nil {
		return nil, err
	}
	req := "GET / HTTP/1.1\r\nHost: " + sni + "\r\n\r\n"
	return loopback(func(c net.Conn) error {
		srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: maxVersion, NextProtos: []string{"http/1.1"}})
		buf := make([]byte, len(req))
		if _, err := io.ReadFull(srv, buf); err != nil {
			return err
		}
		_, err := srv.Write(httpResponse("text/plain", "ok"))
		return err
	}, func(c net.Conn) error {
		cli := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MaxVersion: maxVersion, NextProtos: []string{"h2", "http/1.1"}})
		if _, err := cli.Write([]byte(req)); err != nil {
			return err
		}
		_, err := cli.Read(make([]byte, 512))
		return err
	})
}

func selfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name, Organization: []string{"Omniel E2E"}},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func sshSession() ([]seg, error) {
	hostKey, err := newHostKey()
	if err != nil {
		return nil, err
	}
	return loopback(func(c net.Conn) error {
		cfg := &ssh.ServerConfig{
			ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
			PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
				return nil, nil
			},
		}
		cfg.AddHostKey(hostKey)
		conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return err
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				ch.Reject(ssh.Prohibited, "e2e")
			}
		}()
		conn.Wait() // returns once the client hangs up
		return nil
	}, func(c net.Conn) error {
		conn, _, _, err := ssh.NewClientConn(c, "sshServer:22", &ssh.ClientConfig{
			User: "alice", Auth: []ssh.AuthMethod{ssh.Password("x")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), ClientVersion: "SSH-2.0-OpenSSH_9.6",
		})
		if err != nil {
			return err
		}
		return conn.Close()
	})
}

func newHostKey() (ssh.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}
