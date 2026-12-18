package clickhouse

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/yaklang/omniel/internal/schema"
)

// gen produces rows with production-like cardinalities: 20k internal
// clients, 50k servers, a few thousand names, tens of user agents and
// fingerprints, ts advancing 10µs per row.
type gen struct {
	r  *rand.Rand
	ts time.Time
}

func (g *gen) pick(pool []string) string { return pool[g.r.IntN(len(pool))] }

func (g *gen) meta(dport uint16, transport string) schema.Meta {
	g.ts = g.ts.Add(10 * time.Microsecond)
	src := netip.AddrFrom4([4]byte{10, byte(g.r.IntN(80)), byte(g.r.IntN(256)), byte(1 + g.r.IntN(254))})
	dst := netip.AddrFrom4([4]byte{byte(1 + g.r.IntN(223)), byte(g.r.IntN(16)), byte(g.r.IntN(16)), byte(g.r.IntN(200))})
	sport := uint16(32768 + g.r.IntN(28000))
	return schema.Meta{
		TS: g.ts, CommunityID: schema.CommunityID(protoOf(transport), src, sport, dst, dport),
		SrcIP: src, SrcPort: sport, DstIP: dst, DstPort: dport, Transport: transport,
	}
}

func protoOf(t string) uint8 {
	if t == "udp" {
		return schema.ProtoUDP
	}
	return schema.ProtoTCP
}

func pool(n int, f func(i int) string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

var (
	domains = pool(5000, func(i int) string {
		return fmt.Sprintf("svc%d.%s", i%700, []string{"example.com", "cdn.example.net", "corp.local", "api.vendor.io"}[i%4])
	})
	agents = pool(40, func(i int) string {
		return fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.%d.0 Safari/537.36", 100+i, 4000+i*7)
	})
	ja3s = pool(60, func(i int) string { return fmt.Sprintf("%032x", rand.Uint64()) })
	ja4s = pool(60, func(i int) string {
		return fmt.Sprintf("t13d%02d%02dh2_%012x_%012x", 10+i%8, 12+i%5, rand.Uint64()>>16, rand.Uint64()>>16)
	})
	certs = pool(5000, func(i int) string {
		return fmt.Sprintf("%016x%016x%016x%016x", rand.Uint64(), rand.Uint64(), rand.Uint64(), rand.Uint64())
	})
)

func (g *gen) row(table string) schema.Row {
	switch table {
	case "conn":
		dport := []uint16{443, 443, 443, 80, 53, 22, 445, 3389, 8080}[g.r.IntN(9)]
		m := g.meta(dport, "tcp")
		pk := uint64(1 + g.r.ExpFloat64()*20)
		return &schema.Conn{Meta: m, DurationNs: int64(g.r.ExpFloat64() * 5e9), OrigPkts: pk, RespPkts: pk + uint64(g.r.IntN(5)),
			OrigBytes: pk * uint64(60+g.r.IntN(400)), RespBytes: pk * uint64(60+g.r.IntN(1400)), OrigFlags: 0x1b, RespFlags: 0x1b,
			CloseReason: []string{"fin", "rst", "timeout"}[g.r.IntN(3)], AppProto: []string{"tls", "http", "dns", ""}[g.r.IntN(4)]}
	case "dns":
		name := g.pick(domains)
		r := &schema.DNS{Meta: g.meta(53, "udp"), TransID: uint16(g.r.Uint32()), Query: name, QClass: 1, QType: []uint16{1, 1, 28, 5, 65}[g.r.IntN(5)],
			RD: true, RA: true, Answered: true, RTTNs: int64(g.r.ExpFloat64() * 3e7)}
		for range 1 + g.r.IntN(3) {
			r.Answers = append(r.Answers, fmt.Sprintf("203.0.%d.%d", len(name)%50, g.r.IntN(20)))
			r.AnswerTypes, r.TTLs = append(r.AnswerTypes, 1), append(r.TTLs, 300)
		}
		return r
	case "http":
		return &schema.HTTP{Meta: g.meta(80, "tcp"), Method: []string{"GET", "GET", "GET", "POST"}[g.r.IntN(4)], Host: g.pick(domains),
			URI: fmt.Sprintf("/api/v1/items/%d?page=%d", g.r.IntN(100000), g.r.IntN(20)), Version: "HTTP/1.1", UserAgent: g.pick(agents),
			StatusCode: []uint16{200, 200, 200, 304, 404, 302}[g.r.IntN(6)], StatusMsg: "OK", RespContentType: "application/json",
			RespBodyLen: uint64(g.r.IntN(20000)), Server: "nginx", LatencyNs: int64(g.r.ExpFloat64() * 5e7)}
	case "tls":
		i := g.r.IntN(len(domains))
		return &schema.TLS{Meta: g.meta(443, "tcp"), ClientVersion: 0x0303, Version: 0x0304, Cipher: 0x1301, SNI: domains[i],
			ALPN: []string{"h2", "http/1.1"}, JA3: g.pick(ja3s), JA3S: ja3s[i%len(ja3s)], JA4: g.pick(ja4s), CertSHA256: certs[i],
			Subject: "CN=" + domains[i], Issuer: "CN=Example CA R3,O=Example", Serial: certs[i][:20], SAN: []string{domains[i], "*." + domains[i]},
			NotBefore: time.Unix(1790000000, 0), NotAfter: time.Unix(1797000000, 0), ChainLen: 3, Established: true}
	}
	panic(table)
}

// BenchmarkSink pushes rows through the sink buffers, queue and inserts
// from 8 cores that block instead of dropping, then reports sustained rows/s and compressed bytes per row after the
// parts are merged. Run with -benchtime=2000000x.
func BenchmarkSink(b *testing.B) {
	addr := testAddr(b)
	for _, table := range []string{"conn", "dns", "http", "tls"} {
		b.Run(table, func(b *testing.B) {
			ctx := context.Background()
			db := "omniel_bench"
			const cores = 8
			s, err := New(ctx, Config{Addr: []string{addr}, Database: db, Cores: cores, Writers: 4, MaxBlock: time.Minute})
			if err != nil {
				b.Fatal(err)
			}
			if err := s.conn.Exec(ctx, "TRUNCATE TABLE "+db+"."+table); err != nil {
				b.Fatal(err)
			}
			gens := make([][]schema.Row, cores)
			for i := range gens {
				g := &gen{r: rand.New(rand.NewPCG(uint64(i), 1)), ts: time.Unix(1797000000, 0)}
				for range b.N / cores {
					gens[i] = append(gens[i], g.row(table))
				}
			}
			b.ResetTimer()
			start := time.Now()
			var wg sync.WaitGroup
			for i, rows := range gens {
				wg.Add(1)
				go func(c *core, rows []schema.Row) {
					defer wg.Done()
					for _, r := range rows {
						c.mu.Lock()
						s.buffer(c, r)
						c.mu.Unlock()
					}
				}(s.cores[i], rows)
			}
			wg.Wait()
			if err := s.Close(); err != nil {
				b.Fatal(err)
			}
			elapsed := time.Since(start)
			b.StopTimer()
			st := s.Stats()
			if st.DroppedRows+st.FailedRows != 0 {
				b.Fatalf("stats %+v", st)
			}
			conn, _ := ch.Open(&ch.Options{Addr: []string{addr}})
			defer conn.Close()
			conn.Exec(ctx, "OPTIMIZE TABLE "+db+"."+table+" FINAL")
			var rows, bytes uint64
			conn.QueryRow(ctx, "SELECT sum(rows), sum(data_compressed_bytes) FROM system.parts WHERE active AND database = ? AND table = ?", db, table).Scan(&rows, &bytes)
			b.ReportMetric(float64(st.Rows)/elapsed.Seconds(), "rows/s")
			b.ReportMetric(float64(bytes)/float64(rows), "B/row")
		})
	}
}
