package schema

import (
	"context"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
)

const (
	mysqlLongPassword = 1 << 0 // unset by MariaDB
	mysqlProtocol41   = 1 << 9
	mysqlSSL          = 1 << 11
	mysqlSecure       = 1 << 15
	mysqlPluginAuth   = 1 << 19
)

func mysqlGreeting(version string, caps uint32) []byte {
	b := append([]byte{10}, version...)
	b = append(b, 0, 1, 0, 0, 0)
	b = append(b, "12345678\x00"...)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps))
	b = append(b, 33, 2, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps>>16))
	b = append(b, 21)
	b = append(b, make([]byte, 10)...)
	b = append(b, "123456789012\x00"...)
	return append(b, "caching_sha2_password\x00"...)
}

// mysqlResponse is a handshake response, or an SSL request without a user.
func mysqlResponse(caps uint32, user string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = append(b, 0, 0, 0, 1, 33)
	b = append(b, make([]byte, 23)...)
	if user == "" {
		return b
	}
	b = append(append(b, user...), 0, 0) // empty plugin response
	return append(b, "caching_sha2_password\x00"...)
}

// The login is one row, finished by the server's verdict, for every
// handshake shark decodes.
func TestMySQLLoginFromCapture(t *testing.T) {
	const caps = mysqlProtocol41 | mysqlSSL | mysqlSecure | mysqlPluginAuth
	type packet struct {
		server bool
		data   []byte
	}
	ok := packet{true, []byte{0, 0, 0, 2, 0, 0, 0}}
	denied := packet{true, append([]byte{0xff, 0x15, 0x04}, "#28000denied"...)}
	for _, v := range []struct {
		version string
		base    uint32
	}{{"8.0.36", caps | mysqlLongPassword}, {"10.11.6-MariaDB", caps}} {
		greeting := packet{true, mysqlGreeting(v.version, v.base)}
		login := packet{false, mysqlResponse(v.base&^mysqlSSL, "bob")}
		for _, tt := range []struct {
			name    string
			packets []packet
			want    MySQL
		}{
			{"ok", []packet{greeting, login, ok}, MySQL{Arg: "bob", Success: true}},
			{"denied", []packet{greeting, login, denied}, MySQL{Arg: "bob", ErrorCode: 1045, ErrorMsg: "denied"}},
			{"auth more ok", []packet{greeting, login, {true, []byte{1, 3}}, ok}, MySQL{Arg: "bob", Success: true}},
			{"auth more denied", []packet{greeting, login, {true, []byte{1, 4}}, {false, []byte("x")}, denied},
				MySQL{Arg: "bob", ErrorCode: 1045, ErrorMsg: "denied"}},
			{"tls", []packet{greeting, {false, mysqlResponse(v.base, "")}}, MySQL{}},
		} {
			t.Run(v.version+"/"+tt.name, func(t *testing.T) {
				seq := [2]uint32{1000, 2000}
				var frames [][]gopacket.SerializableLayer
				segment := func(dir int, syn, ack bool, payload []byte) {
					ips, ports := [2]string{"192.0.2.1", "192.0.2.2"}, [2]layers.TCPPort{40000, 3306}
					f := udp4(hostMAC, serverMAC, ips[dir], ips[1-dir], 0, 0, gopacket.Payload(payload))
					ip := f[1].(*layers.IPv4)
					ip.Protocol = layers.IPProtocolTCP
					tcp := &layers.TCP{SrcPort: ports[dir], DstPort: ports[1-dir], Seq: seq[dir], Ack: seq[1-dir],
						SYN: syn, ACK: ack, PSH: len(payload) > 0, Window: 65535}
					tcp.SetNetworkLayerForChecksum(ip)
					f[2] = tcp
					frames = append(frames, f)
					seq[dir] += uint32(len(payload))
					if syn {
						seq[dir]++
					}
				}
				segment(0, true, false, nil)
				segment(1, true, true, nil)
				segment(0, false, true, nil)
				for i, p := range tt.packets {
					n := len(p.data)
					dir := 0
					if p.server {
						dir = 1
					}
					segment(dir, false, true, append([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(i)}, p.data...))
				}
				m, rows := collect()
				events := 0
				if _, err := shark.Analyze(context.Background(), lanCapture(t, frames...), func(e *shark.Event) error {
					if e.Protocol == "mysql" && e.Status == "decoded" {
						events++
					}
					m.Event(e)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				m.Close()
				if events != len(tt.packets) {
					t.Fatalf("shark decoded %d of %d packets", events, len(tt.packets))
				}
				if len(*rows) != 1 {
					t.Fatalf("got %d rows: %+v", len(*rows), *rows)
				}
				got, want := (*rows)[0].(*MySQL), tt.want
				want.Meta, want.Command, want.ServerVersion = got.Meta, "login", v.version
				if !reflect.DeepEqual(*got, want) {
					t.Fatalf("got %+v\nwant %+v", *got, want)
				}
				if got.SrcPort != 40000 {
					t.Fatalf("meta %+v", got.Meta)
				}
			})
		}
	}
}
