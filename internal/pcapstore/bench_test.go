package pcapstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket/pcapgo"
)

const (
	benchSize    = 600
	benchFlows   = 4096
	benchPackets = 1 << 18
)

func populate(b *testing.B, s *Store, cores, n int) {
	var wg sync.WaitGroup
	for core := 0; core < cores; core++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := frame(benchSize, false)
			for i := core; i < n; i += cores {
				binary.BigEndian.PutUint16(d[34:], flow.SrcPort+uint16(i%benchFlows))
				if err := s.WritePacket(core, info(int64(i+1), len(d)), eth, d); err != nil {
					b.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	must(b, s.Close())
}

// Run with -cpu=1,8 -benchtime=262144x. Includes rotation, indexing and Close.
func BenchmarkWrite(b *testing.B) {
	cores := runtime.GOMAXPROCS(0)
	s := openStore(b, Config{b.TempDir(), cores, time.Second, 4 << 20, 192 << 20})
	b.SetBytes(benchSize)
	b.ResetTimer()
	populate(b, s, cores, b.N)
}

func BenchmarkExport(b *testing.B) {
	s := openStore(b, Config{b.TempDir(), 1, time.Second, 4 << 20, 192 << 20})
	populate(b, s, 1, benchPackets)
	q := Query{CommunityID: flowID, StartNs: 1, EndNs: benchPackets}
	var buf bytes.Buffer
	must(b, s.Export(context.Background(), &buf, q))
	if buf.Len() != fileHeader+benchPackets/benchFlows*(recordHeader+benchSize) {
		b.Fatalf("unexpected export size %d", buf.Len())
	}
	b.Run("index", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			must(b, s.Export(context.Background(), io.Discard, q))
		}
	})
	b.Run("scan", func(b *testing.B) {
		id := flow.id()
		for i := 0; i < b.N; i++ {
			w := pcapgo.NewWriterNanos(io.Discard)
			must(b, w.WriteFileHeader(snaplen, eth))
			for _, block := range s.blocks {
				f, err := os.Open(block.path)
				if err != nil {
					b.Fatal(err)
				}
				r, err := pcapgo.NewReader(f)
				if err != nil {
					b.Fatal(err)
				}
				for {
					d, ci, err := r.ZeroCopyReadPacketData()
					if err == io.EOF {
						break
					}
					if err != nil {
						b.Fatal(err)
					}
					if got, ok := packetID(eth, d); ok && got == id {
						must(b, w.WritePacket(ci, d))
					}
				}
				must(b, f.Close())
			}
		}
	})
}
