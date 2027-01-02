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
	mysqlDeprecateEOF = 1 << 24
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

func mysqlLenEncString(s string) []byte {
	return append([]byte{byte(len(s))}, s...)
}

func mysqlColumnDef(name string, colType byte) []byte {
	var b []byte
	for _, s := range []string{"def", "", "", "", name, name} {
		b = append(b, mysqlLenEncString(s)...)
	}
	b = append(b, 0x0c)          // fixed fields length
	b = append(b, 33, 0)         // charset
	b = append(b, 4, 0, 0, 0)    // max column length
	b = append(b, colType)       // column type
	b = append(b, 0, 0, 0, 0, 0) // flags, decimals, filler
	return b
}

func mysqlPrepareOK(stmtID uint32, cols, params uint16) []byte {
	b := []byte{0x00}
	b = binary.LittleEndian.AppendUint32(b, stmtID)
	b = binary.LittleEndian.AppendUint16(b, cols)
	b = binary.LittleEndian.AppendUint16(b, params)
	b = append(b, 0x00, 0x00, 0x00) // reserved, warning count
	return b
}

func mysqlExecuteInt32(stmtID uint32, flags byte, val int32) []byte {
	b := []byte{0x17}
	b = binary.LittleEndian.AppendUint32(b, stmtID)
	b = append(b, flags)
	b = binary.LittleEndian.AppendUint32(b, 1) // iteration count
	b = append(b, 0x00, 0x01)                  // null bitmap (non-null), new-params-bound
	b = binary.LittleEndian.AppendUint16(b, 3) // MYSQL_TYPE_LONG
	b = binary.LittleEndian.AppendUint32(b, uint32(val))
	return b
}

func mysqlBinaryInt32Row(val int32) []byte {
	b := []byte{0x00, 0x00} // packet header + null bitmap for 1 column
	return binary.LittleEndian.AppendUint32(b, uint32(val))
}

func mysqlEOF(deprecated bool) []byte {
	if deprecated {
		return []byte{0xfe, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	}
	return []byte{0xfe, 0x00, 0x00, 0x02, 0x00}
}

func TestMySQLPreparedFromCapture(t *testing.T) {
	type wirePacket struct {
		server bool
		seq    byte
		data   []byte
	}
	ok := []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	syntaxErr := append([]byte{0xff, 0x28, 0x04}, "#42000syntax error"...)
	colDef := mysqlColumnDef("id", 3)

	for _, tt := range []struct {
		name       string
		deprecated bool
	}{
		{"legacy-eof", false},
		{"deprecate-eof", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			caps := uint32(mysqlLongPassword | mysqlProtocol41 | mysqlSecure | mysqlPluginAuth)
			if tt.deprecated {
				caps |= mysqlDeprecateEOF
			}
			eof := mysqlEOF(tt.deprecated)
			var pkts []wirePacket
			add := func(server bool, seq byte, data []byte) {
				pkts = append(pkts, wirePacket{server, seq, data})
			}
			// Login.
			add(true, 0, mysqlGreeting("8.0.36", caps))
			add(false, 1, mysqlResponse(caps, "app"))
			add(true, 2, ok)

			// COM_STMT_PREPARE (SELECT with 1 param, 1 result column).
			add(false, 0, append([]byte{0x16}, "SELECT id FROM items WHERE id = ?"...))
			s := byte(1)
			add(true, s, mysqlPrepareOK(1, 1, 1))
			s++
			add(true, s, colDef)
			s++
			if !tt.deprecated {
				add(true, s, eof)
				s++
			}
			add(true, s, colDef)
			s++
			if !tt.deprecated {
				add(true, s, eof)
			}

			// COM_STMT_EXECUTE returning 2 binary rows.
			add(false, 0, mysqlExecuteInt32(1, 0, 42))
			s = 1
			add(true, s, []byte{0x01}) // 1 column
			s++
			add(true, s, colDef)
			s++
			if !tt.deprecated {
				add(true, s, eof)
				s++
			}
			add(true, s, mysqlBinaryInt32Row(42))
			s++
			add(true, s, mysqlBinaryInt32Row(43))
			s++
			add(true, s, eof)

			if !tt.deprecated {
				// COM_STMT_EXECUTE opening a read-only cursor, followed by COM_STMT_FETCH.
				add(false, 0, mysqlExecuteInt32(1, 1, 42))
				add(true, 1, []byte{0x01})
				add(true, 2, colDef)
				add(true, 3, []byte{0xfe, 0x00, 0x00, 0x40, 0x00}) // SERVER_STATUS_CURSOR_EXISTS

				fetch := binary.LittleEndian.AppendUint32([]byte{0x1c}, 1)
				fetch = binary.LittleEndian.AppendUint32(fetch, 1)
				add(false, 0, fetch)
				add(true, 1, mysqlBinaryInt32Row(42))
				add(true, 2, []byte{0xfe, 0x00, 0x00, 0x80, 0x00}) // SERVER_STATUS_LAST_ROW_SENT
			}

			// COM_STMT_RESET.
			add(false, 0, binary.LittleEndian.AppendUint32([]byte{0x1a}, 1))
			add(true, 1, ok)

			// COM_STMT_CLOSE (no server response).
			add(false, 0, binary.LittleEndian.AppendUint32([]byte{0x19}, 1))

			// COM_STMT_PREPARE DML with 1 param and 0 columns (tests deprecate-eof completion).
			add(false, 0, append([]byte{0x16}, "DELETE FROM items WHERE id = ?"...))
			s = 1
			add(true, s, mysqlPrepareOK(2, 0, 1))
			s++
			add(true, s, colDef)
			s++
			if !tt.deprecated {
				add(true, s, eof)
			}

			// COM_STMT_EXECUTE returning OK.
			add(false, 0, mysqlExecuteInt32(2, 0, 42))
			add(true, 1, ok)

			// COM_STMT_PREPARE returning ERR.
			add(false, 0, append([]byte{0x16}, "INVALID SQL"...))
			add(true, 1, syntaxErr)

			// Classic COM_QUERY after prepared commands.
			add(false, 0, append([]byte{0x03}, "SELECT 1"...))
			add(true, 1, ok)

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
			for _, p := range pkts {
				n := len(p.data)
				dir := 0
				if p.server {
					dir = 1
				}
				segment(dir, false, true, append([]byte{byte(n), byte(n >> 8), byte(n >> 16), p.seq}, p.data...))
			}

			m, rows := collect()
			var decoded int
			if _, err := shark.Analyze(context.Background(), lanCapture(t, frames...), func(e *shark.Event) error {
				if e.Protocol == "mysql" && e.Status == "decoded" {
					decoded++
				}
				m.Event(e)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if decoded != len(pkts) {
				t.Fatalf("shark decoded %d of %d packets", decoded, len(pkts))
			}
			// Every command completed before Close; nothing should remain open.
			if len(m.open) != 0 {
				t.Fatalf("%d rows still open before Close", len(m.open))
			}
			m.Close()

			want := []MySQL{
				{Command: "login", Arg: "app", ServerVersion: "8.0.36", Success: true},
				{Command: "COM_STMT_PREPARE", Arg: "SELECT id FROM items WHERE id = ?", Success: true},
				{Command: "COM_STMT_EXECUTE", Arg: "1", Success: true, Rows: 2},
			}
			if !tt.deprecated {
				want = append(want,
					MySQL{Command: "COM_STMT_EXECUTE", Arg: "1", Success: true, Rows: 0},
					MySQL{Command: "COM_STMT_FETCH", Arg: "1", Success: true, Rows: 1},
				)
			}
			want = append(want,
				MySQL{Command: "COM_STMT_RESET", Arg: "1", Success: true},
				MySQL{Command: "COM_STMT_CLOSE", Arg: "1", Success: false},
				MySQL{Command: "COM_STMT_PREPARE", Arg: "DELETE FROM items WHERE id = ?", Success: true},
				MySQL{Command: "COM_STMT_EXECUTE", Arg: "2", Success: true},
				MySQL{Command: "COM_STMT_PREPARE", Arg: "INVALID SQL", Success: false, ErrorCode: 1064},
				MySQL{Command: "COM_QUERY", Arg: "SELECT 1", Success: true},
			)
			if len(*rows) != len(want) {
				t.Fatalf("got %d rows, want %d: %+v", len(*rows), len(want), *rows)
			}
			for i, w := range want {
				got := (*rows)[i].(*MySQL)
				if got.SrcPort != 40000 || got.DstPort != 3306 {
					t.Errorf("row %d meta = %+v", i, got.Meta)
				}
				w.Meta = got.Meta
				if !reflect.DeepEqual(*got, w) {
					t.Errorf("row %d:\n got %+v\nwant %+v", i, *got, w)
				}
			}
		})
	}
}

func TestMySQLPreparedOrphanResponseKeepsClientAsSource(t *testing.T) {
	m, rows := collect()
	resp := event("mysql", "10.0.0.2:3306", "10.0.0.1:40000", 0, nil)
	resp.Direction, resp.TransactionID, resp.ResponseTo = 1, 9, 9
	resp.Session = map[string]any{
		"Profile":           "prepared",
		"Phase":             "prepared",
		"Next Phase":        "command",
		"Response Complete": true,
		"Statement ID":      uint32(7),
		"Rows Observed":     uint64(3),
	}
	m.Event(resp)
	if len(*rows) != 1 {
		t.Fatalf("got %d rows", len(*rows))
	}
	got := (*rows)[0].(*MySQL)
	if got.SrcPort != 40000 || got.DstPort != 3306 || got.Arg != "7" || !got.Success || got.Rows != 3 {
		t.Fatalf("got %+v", got)
	}
}

func TestMySQLPreparedDoesNotCollideWithClassicOpenRow(t *testing.T) {
	m, rows := collect()
	classic := event("mysql", "10.0.0.1:40000", "10.0.0.2:3306", 0, map[string]any{
		"Classic Packet": map[string]any{"Query Bytes": "SELECT 1"},
	})
	classic.Metadata = map[string]any{"Layout Context": "command", "Command Name": "COM_QUERY"}
	classic.Session = map[string]any{"Transaction ID": uint64(1)}
	m.Event(classic)

	prepReq := event("mysql", "10.0.0.1:40000", "10.0.0.2:3306", 0, nil)
	prepReq.TransactionID = 1
	prepReq.Session = map[string]any{
		"Profile":    "prepared",
		"Phase":      "command",
		"Next Phase": "prepared",
		"Command":    "COM_STMT_PREPARE",
		"SQL":        "SELECT 2",
	}
	m.Event(prepReq)

	prepResp := event("mysql", "10.0.0.2:3306", "10.0.0.1:40000", 0, nil)
	prepResp.Direction, prepResp.TransactionID, prepResp.ResponseTo = 1, 1, 1
	prepResp.Session = map[string]any{
		"Profile":           "prepared",
		"Phase":             "prepared",
		"Next Phase":        "command",
		"Response Complete": true,
		"Statement ID":      uint32(1),
	}
	m.Event(prepResp)
	m.Close()

	if len(*rows) != 2 {
		t.Fatalf("got %d rows, want 2: %+v", len(*rows), *rows)
	}
	if r := (*rows)[0].(*MySQL); r.Command != "COM_STMT_PREPARE" || r.Arg != "SELECT 2" || !r.Success {
		t.Fatalf("prepared row = %+v", r)
	}
	if r := (*rows)[1].(*MySQL); r.Command != "COM_QUERY" || r.Arg != "SELECT 1" || r.Success {
		t.Fatalf("classic row = %+v", r)
	}
}
