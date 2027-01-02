package intel

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/shark"

	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
)

type recorder struct {
	alerts []*detect.Alert
	err    error
}

func (r *recorder) WriteAlert(a *detect.Alert) error {
	r.alerts = append(r.alerts, a)
	return r.err
}

func fixture(t *testing.T) (*Engine, *recorder) {
	t.Helper()
	r := new(recorder)
	g, err := New([]Source{
		{Name: "mixed", Path: "testdata/local.csv", Format: "csv", Confidence: 55, Tags: []string{"default"}},
		{Name: "ip", Path: "testdata/addresses.txt", Type: "ip"},
		{Name: "bundle", Path: "testdata/bundle.json", Format: "stix"},
	}, r)
	if err != nil {
		t.Fatal(err)
	}
	return g, r
}

func (r *recorder) check(t *testing.T, want ...string) {
	t.Helper()
	var fields []string
	for _, a := range r.alerts {
		var d struct {
			Indicator
			Field, Observed string
		}
		if err := json.Unmarshal([]byte(a.Detail), &d); err != nil {
			t.Fatal(err)
		}
		if a.Source != "intel" || a.Type != "alert" || a.SignatureID == 0 || d.Source == "" || d.Value == "" || d.Observed == "" {
			t.Fatalf("bad alert %+v", a)
		}
		fields = append(fields, d.Field)
	}
	if !slices.Equal(fields, want) {
		t.Fatalf("got %v, want %v", fields, want)
	}
	r.alerts = nil
}

func TestTLSCapture(t *testing.T) {
	g, r := fixture(t)
	f, err := os.Open("../schema/testdata/tls13-sni.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := shark.Analyze(context.Background(), f, func(e *shark.Event) error { return g.WriteEvent(0, e) }); err != nil {
		t.Fatal(err)
	}
	for _, a := range r.alerts {
		if a.CommunityID != "1:Sn7PCqJ+A7jFwVox49YIJjZDaZ8=" || a.AppProto != "tls" || a.TsNs == 0 || a.SrcIP != "127.0.0.1" {
			t.Fatalf("bad metadata %+v", a)
		}
	}
	r.check(t, "sni", "ja3", "ja4", "ja3s")
}

// engine holds one feed with the given type and value pairs.
func engine(t *testing.T, indicators ...string) (*Engine, *recorder) {
	t.Helper()
	x := new(index)
	for i := 0; i < len(indicators); i += 2 {
		if err := x.add(Indicator{Type: indicators[i], Value: indicators[i+1], Source: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	f, r := new(feed), new(recorder)
	f.current.Store(x)
	return &Engine{feeds: []*feed{f}, sink: r}, r
}

// The capture holds the protected client and server Initials of RFC 9001
// appendix A.
func TestQUICCapture(t *testing.T) {
	g, r := engine(t, "domain", "example.com", "ja3", "41bc9ae914d6cb3bd0bd0a5453ab7d7f",
		"ja4", "q13d0211an_62ed6f6ca7ad_4d634acda6c0", "ja3s", "eb1d94daa7e0344597e756a1fb6e7054")
	f, err := os.Open("testdata/quic-rfc9001.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := shark.Analyze(context.Background(), f, func(e *shark.Event) error { return g.WriteEvent(0, e) }); err != nil {
		t.Fatal(err)
	}
	for _, a := range r.alerts {
		if a.AppProto != "quic" || a.Transport != "udp" || a.CommunityID == "" {
			t.Fatalf("bad metadata %+v", a)
		}
	}
	r.check(t, "sni", "ja3", "ja4", "ja3s")
}

func TestQUICMatchesHandshakeOnce(t *testing.T) {
	g, r := engine(t, "domain", "example.com")
	// Later packets of the connection repeat the SNI without a handshake.
	g.WriteEvent(0, &shark.Event{Protocol: "quic", Status: "decoded", Session: map[string]any{"SNI": "example.com"}})
	r.check(t)
}

func TestFlowAndDNS(t *testing.T) {
	g, r := fixture(t)
	flow := pipeline.FlowRecord{CommunityID: "cid", LastSeenNs: 17, SrcIP: "::ffff:192.0.2.42", DstIP: "2001:db8:1::42", DstPort: 53}
	if err := g.WriteFlow(0, &flow); err != nil {
		t.Fatal(err)
	}
	for _, a := range r.alerts {
		if a.CommunityID != "cid" || a.TsNs != 17 || a.DstPort != 53 {
			t.Fatalf("bad flow %+v", a)
		}
	}
	r.check(t, "src_ip", "src_ip", "dst_ip")
	e := &shark.Event{Protocol: "dns", Status: "decoded", Fields: map[string]any{
		"Response": false, "Questions": []map[string]any{{"Name": "notomniel.test"}, {"Name": "X.Sub.omniel.test."}, {"Name": "example.org"}},
	}}
	if err := g.WriteEvent(1, e); err != nil {
		t.Fatal(err)
	}
	if len(r.alerts) != 1 {
		t.Fatalf("got %d alerts", len(r.alerts))
	}
	var i Indicator
	if err := json.Unmarshal([]byte(r.alerts[0].Detail), &i); err != nil || i.Source != "local" || i.Confidence != 85 || i.Expires.Year() != 2099 || !slices.Equal(i.Tags, []string{"fixture", "test"}) {
		t.Fatal(r.alerts[0].Detail)
	}
	r.check(t, "query")
	e.Fields["Response"] = true
	e.Fields["Answers"] = []map[string]any{{"Address": "192.0.2.16"}, {"Target": "example.org"}, {"Address": "2001:db8::1"}}
	g.WriteEvent(1, e)
	r.check(t, "answer", "answer")
	r.err = errors.New("sink failure")
	if err := g.WriteEvent(1, e); !errors.Is(err, r.err) {
		t.Fatal(err)
	}
}

// Messages over TCP match like those over UDP.
func TestDNSOverTCP(t *testing.T) {
	g, r := engine(t, "domain", "a.test", "ip", "192.0.2.16")
	s, err := shark.NewSession("tcp", 40000, 53, shark.Budget{})
	if err != nil {
		t.Fatal(err)
	}
	const question = "\x01a\x04test\x00\x00\x01\x00\x01"
	feed := func(dir int, msg string) {
		t.Helper()
		for _, e := range s.Feed(dir, time.Unix(1700000000, 0), []byte("\x00"+string(rune(len(msg)))+msg)).Events {
			if err := g.WriteEvent(0, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	feed(0, "\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"+question)
	r.check(t, "query")
	feed(1, "\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"+question+
		"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x10")
	r.check(t, "answer")
}

func TestHTTP(t *testing.T) {
	g, r := fixture(t)
	line := map[string]any{"Path": "/a?b=2"}
	req := map[string]any{"FirstLine": line, "Headers": []any{"User-Agent: omniel", "hOsT: SuB.Omniel.test.:80"}}
	e := &shark.Event{Protocol: "http", Status: "decoded", Fields: map[string]any{"Message": map[string]any{"HTTP Request": req}}}
	g.WriteEvent(0, e)
	r.check(t, "host", "url")
	line["Path"] = "/A?b=2"
	g.WriteEvent(0, e)
	r.check(t, "host")
	e.Fields = map[string]any{"Host": "example.org", "Request URI": "https://example.org/Case"}
	g.WriteEvent(0, e)
	r.check(t, "url")
	e.Status = "error"
	g.WriteEvent(0, e)
	r.check(t)
}

func TestHTTPOmittedPayload(t *testing.T) {
	g, r := engine(t, "domain", "omniel.test", "url", "http://sub.omniel.test/a?b=2")

	// Validated headers with omitted body match both domain and URL.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http", Status: "limited", Completeness: "headers", ExpertCode: "HTTPPayloadOmitted",
		Fields: map[string]any{"Host": "Sub.Omniel.test:80", "Request URI": "/a?b=2"},
	})
	r.check(t, "host", "url")

	// Omitted response carries no request Host or Request URI fields.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http", Status: "limited", Completeness: "headers", ExpertCode: "HTTPPayloadOmitted",
		Fields: map[string]any{"Protocol": "HTTP/1.1", "Status Code": 200, "Headers": map[string]any{"Host": []string{"sub.omniel.test"}}},
	})
	r.check(t)

	// Other limited events without validated omitted-body headers are ignored.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http", Status: "limited",
		Fields: map[string]any{"Host": "sub.omniel.test", "Request URI": "/a?b=2"},
	})
	g.WriteEvent(0, &shark.Event{
		Protocol: "dns", Status: "limited", Completeness: "headers", ExpertCode: "HTTPPayloadOmitted",
		Fields: map[string]any{"Response": false, "Questions": []map[string]any{{"Name": "sub.omniel.test"}}},
	})
	r.check(t)
}

func TestCertAndFileHashes(t *testing.T) {
	g, r := fixture(t)
	msgs := []map[string]any{{"Type": byte(11), "Certificates": []map[string]any{{"SHA256": strings.Repeat("a", 64)}, {"SHA256": strings.Repeat("b", 64)}}}}
	g.WriteEvent(0, &shark.Event{Protocol: "tls", Status: "decoded", Session: map[string]any{"Handshake Messages": msgs}})
	r.check(t, "cert_sha256")
	g.WriteEvent(0, &shark.Event{Protocol: "dtls", Status: "decoded", Session: map[string]any{"Records": []map[string]any{{"Handshakes": msgs}}}})
	r.check(t, "cert_sha256")
	for alg, d := range map[string]string{"md5": "0149f47eabf9a20d0893e2a44e5a6323", "sha1": strings.Repeat("A", 40), "sha256": strings.Repeat("A", 64)} {
		hits := g.LookupFileHash(alg, d)
		if len(hits) != 1 || hits[0].Type != alg || hits[0].Source != "bundle" {
			t.Fatalf("%s: %+v", alg, hits)
		}
	}
	if len(g.LookupFileHash("sha256", strings.Repeat("b", 64))) != 0 {
		t.Fatal("certificate matched a file")
	}
}

func TestPlatformFeedSwap(t *testing.T) {
	r := new(recorder)
	g, err := New(nil, r)
	if err != nil {
		t.Fatal(err)
	}
	p := g.AttachPlatform()
	f := &pipeline.FlowRecord{SrcIP: "192.0.2.7"}
	check := func(fields ...string) {
		t.Helper()
		r.alerts = nil
		if err := g.WriteFlow(0, f); err != nil {
			t.Fatal(err)
		}
		r.check(t, fields...)
	}
	check()
	csv := []byte("type,value,source,confidence,tags,expires\nip,192.0.2.7,openxdr:manual,,severity:4,\n")
	if n, err := p.Replace(csv); err != nil || n != 1 {
		t.Fatal("platform snapshot rejected")
	}
	check("src_ip")
	if _, err := p.Replace([]byte("malformed")); err == nil {
		t.Fatal("accepted malformed snapshot")
	}
	check("src_ip")
	if _, err := p.Replace(nil); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestHTTP3RequestHeaders(t *testing.T) {
	g, r := engine(t, "domain", "omniel.test", "url", "https://omniel.test/a%2Fb")
	headers := []map[string]any{
		{"Name": ":scheme", "Value": "https"},
		{"Name": ":authority", "Value": "omniel.test:443"},
		{"Name": ":path", "Value": "/a%2Fb"},
	}
	g.WriteEvent(0, &shark.Event{Protocol: "http3", Status: "decoded", Session: map[string]any{
		"HTTP3 Frames": []map[string]any{
			{"Header Kind": "response", "Headers": headers},
			{"Header Kind": "request", "Headers": headers},
			{"Header Kind": "trailers", "Headers": headers},
		},
	}})
	r.check(t, "host", "url")
}

func TestHTTP2RequestHosts(t *testing.T) {
	g, r := engine(t, "domain", "one.test", "domain", "two.test", "url", "https://two.test/p")
	g.WriteEvent(0, &shark.Event{Protocol: "http2", Status: "decoded", Session: map[string]any{
		"Header Kind": "request",
		"Headers": []map[string]any{
			{"Name": ":authority", "Value": "one.test"},
			{"Name": ":scheme", "Value": "https"},
			{"Name": ":path", "Value": "/p"},
			{"Name": "host", "Value": "two.test"},
			{"Name": "host", "Value": "ONE.test:443"},
			{"Name": "host", "Value": ""},
		},
	}})
	r.check(t, "host", "host", "url")
}

func TestDoHAndIPP(t *testing.T) {
	g, r := engine(t,
		"domain", "omniel.test",
		"domain", "query.test",
		"ip", "192.0.2.16",
		"url", "http://sub.omniel.test/dns-query",
		"url", "http://sub.omniel.test/ipp/print",
	)

	// Decoded HTTP/1.1 IPP request matches HTTP indicators.
	ippReq := map[string]any{
		"FirstLine": map[string]any{"Method": "POST", "Path": "/ipp/print"},
		"Headers":   []any{"Host: sub.omniel.test"},
	}
	g.WriteEvent(0, &shark.Event{
		Protocol: "ipp",
		Status:   "decoded",
		Fields:   map[string]any{"Message": map[string]any{"HTTP Request": ippReq}},
	})
	r.check(t, "host", "url")

	// Non-decoded IPP events are ignored.
	g.WriteEvent(0, &shark.Event{
		Protocol: "ipp",
		Status:   "malformed",
		Fields:   map[string]any{"Message": map[string]any{"HTTP Request": ippReq}},
	})
	r.check(t)

	// Decoded HTTP/1.1 DoH request matches HTTP and embedded DNS indicators.
	dohReq := map[string]any{
		"FirstLine": map[string]any{"Method": "POST", "Path": "/dns-query"},
		"Headers":   []any{"Host: sub.omniel.test"},
	}
	g.WriteEvent(0, &shark.Event{
		Protocol: "doh",
		Status:   "decoded",
		Fields:   map[string]any{"Message": map[string]any{"HTTP Request": dohReq}},
		Session: map[string]any{
			"HTTP Version": "1.1",
			"DNS": map[string]any{
				"Response":  false,
				"Questions": []map[string]any{{"Name": "a.query.test"}},
			},
		},
	})
	r.check(t, "host", "url", "query")

	// Decoded HTTP/1.1 DoH response matches embedded DNS answer IPs.
	g.WriteEvent(0, &shark.Event{
		Protocol: "doh",
		Status:   "decoded",
		Fields:   map[string]any{"Message": map[string]any{"HTTP Response": map[string]any{}}},
		Session: map[string]any{
			"HTTP Version": "1.1",
			"DNS": map[string]any{
				"Response": true,
				"Answers":  []map[string]any{{"Address": "192.0.2.16"}},
			},
		},
	})
	r.check(t, "answer")

	// Decoded HTTP/2 DoH request matches HTTP/2 headers and embedded DNS.
	g.WriteEvent(0, &shark.Event{
		Protocol: "doh",
		Status:   "decoded",
		Session: map[string]any{
			"HTTP Version": "2",
			"Header Kind":  "request",
			"Headers": []map[string]any{
				{"Name": ":method", "Value": "POST"},
				{"Name": ":scheme", "Value": "http"},
				{"Name": ":authority", "Value": "sub.omniel.test"},
				{"Name": ":path", "Value": "/dns-query"},
			},
			"DNS": map[string]any{
				"Response":  false,
				"Questions": []map[string]any{{"Name": "a.query.test"}},
			},
		},
	})
	r.check(t, "host", "url", "query")

	// Decoded HTTP/2 DoH DATA frame with DNS payload only matches DNS.
	g.WriteEvent(0, &shark.Event{
		Protocol: "doh",
		Status:   "decoded",
		Session: map[string]any{
			"HTTP Version": "2",
			"DNS": map[string]any{
				"Response": true,
				"Answers":  []map[string]any{{"Address": "192.0.2.16"}},
			},
		},
	})
	r.check(t, "answer")
}

func TestRequestTargetDomain(t *testing.T) {
	g, r := engine(t, "domain", "target.test")

	httpEvent := func(method, path string, headers ...any) *shark.Event {
		return &shark.Event{
			Protocol: "http",
			Status:   "decoded",
			Fields: map[string]any{
				"Message": map[string]any{
					"HTTP Request": map[string]any{
						"FirstLine": map[string]any{"Method": method, "Path": path},
						"Headers":   headers,
					},
				},
			},
		}
	}

	// Absolute-form HTTP/1.1 with unrelated Host matches target domain.
	g.WriteEvent(0, httpEvent("GET", "http://sub.target.test/p", "Host: other.example"))
	r.check(t, "host")

	// Absolute-form HTTP/1.0 without Host matches target domain.
	g.WriteEvent(0, httpEvent("GET", "https://sub.target.test:8443/p"))
	r.check(t, "host")

	// Absolute-form with matching Host deduplicates the domain match.
	g.WriteEvent(0, httpEvent("GET", "http://sub.target.test:80/p", "Host: SUB.TARGET.TEST."))
	r.check(t, "host")

	// CONNECT authority-form with unrelated or absent Host matches target domain.
	g.WriteEvent(0, httpEvent("CONNECT", "sub.target.test:443", "Host: other.example"))
	r.check(t, "host")
	g.WriteEvent(0, httpEvent("CONNECT", "sub.target.test:443"))
	r.check(t, "host")

	// CONNECT with matching Host deduplicates the domain match.
	g.WriteEvent(0, httpEvent("CONNECT", "sub.target.test:443", "Host: sub.target.test:443"))
	r.check(t, "host")

	// Asterisk-form OPTIONS does not match.
	g.WriteEvent(0, httpEvent("OPTIONS", "*", "Host: other.example"))
	r.check(t)

	// HTTP/2 absolute-form :path with unrelated :authority matches target domain.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http2",
		Status:   "decoded",
		Session: map[string]any{
			"Header Kind": "request",
			"Headers": []map[string]any{
				{"Name": ":method", "Value": "GET"},
				{"Name": ":scheme", "Value": "http"},
				{"Name": ":authority", "Value": "other.example"},
				{"Name": ":path", "Value": "http://sub.target.test/p"},
			},
		},
	})
	r.check(t, "host")

	// HTTP/2 matching :authority and absolute :path deduplicates the domain match.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http2",
		Status:   "decoded",
		Session: map[string]any{
			"Header Kind": "request",
			"Headers": []map[string]any{
				{"Name": ":method", "Value": "GET"},
				{"Name": ":scheme", "Value": "http"},
				{"Name": ":authority", "Value": "sub.target.test"},
				{"Name": ":path", "Value": "http://sub.target.test/p"},
			},
		},
	})
	r.check(t, "host")

	// HTTP/2 CONNECT with authority-form :path matches target domain.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http2",
		Status:   "decoded",
		Session: map[string]any{
			"Header Kind": "request",
			"Headers": []map[string]any{
				{"Name": ":method", "Value": "CONNECT"},
				{"Name": ":authority", "Value": "other.example"},
				{"Name": ":path", "Value": "sub.target.test:443"},
			},
		},
	})
	r.check(t, "host")

	// HTTP/3 absolute-form :path matches target domain and deduplicates with :authority.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http3",
		Status:   "decoded",
		Session: map[string]any{
			"HTTP3 Frames": []map[string]any{
				{
					"Header Kind": "request",
					"Headers": []map[string]any{
						{"Name": ":method", "Value": "GET"},
						{"Name": ":scheme", "Value": "https"},
						{"Name": ":authority", "Value": "other.example"},
						{"Name": ":path", "Value": "https://sub.target.test/p"},
					},
				},
				{
					"Header Kind": "request",
					"Headers": []map[string]any{
						{"Name": ":method", "Value": "GET"},
						{"Name": ":scheme", "Value": "https"},
						{"Name": ":authority", "Value": "sub.target.test"},
						{"Name": ":path", "Value": "https://sub.target.test/p"},
					},
				},
			},
		},
	})
	r.check(t, "host", "host")
}

func TestLongDomainSuffix(t *testing.T) {
	maxDomain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 56) + ".test"
	if len(maxDomain) != 253 {
		t.Fatalf("maxDomain len = %d, want 253", len(maxDomain))
	}
	g, r := engine(t, "domain", "omniel.test", "domain", maxDomain)

	longHost := strings.Repeat("a", 250) + ".omniel.test"
	manyLabels := strings.Repeat("a.", 500) + "omniel.test"

	// DNS query whose escaped presentation name exceeds 254 bytes.
	escapedDNS := strings.Repeat(`\001`, 64) + ".omniel.test"
	g.WriteEvent(0, &shark.Event{
		Protocol: "dns",
		Status:   "decoded",
		Fields: map[string]any{
			"Response":  false,
			"Questions": []map[string]any{{"Name": escapedDNS}},
		},
	})
	r.check(t, "query")

	// HTTP/1.1 Host exceeding 254 bytes.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http",
		Status:   "decoded",
		Fields: map[string]any{
			"Message": map[string]any{
				"HTTP Request": map[string]any{
					"FirstLine": map[string]any{"Method": "GET", "Path": "/"},
					"Headers":   []any{"Host: " + longHost},
				},
			},
		},
	})
	r.check(t, "host")

	// HTTP/2 :authority exceeding 254 bytes.
	g.WriteEvent(0, &shark.Event{
		Protocol: "http2",
		Status:   "decoded",
		Session: map[string]any{
			"Header Kind": "request",
			"Headers": []map[string]any{
				{"Name": ":method", "Value": "GET"},
				{"Name": ":scheme", "Value": "https"},
				{"Name": ":authority", "Value": manyLabels},
				{"Name": ":path", "Value": "/"},
			},
		},
	})
	r.check(t, "host")

	// TLS SNI exceeding 254 bytes and boundary 255-byte name wrapping a 253-byte indicator.
	for _, sni := range []string{longHost, "x." + maxDomain} {
		g.WriteEvent(0, &shark.Event{
			Protocol: "tls",
			Status:   "decoded",
			Session: map[string]any{
				"SNI":                sni,
				"Handshake Messages": []map[string]any{{"Type": byte(1)}},
			},
		})
		r.check(t, "sni")
	}

	// Long name without dots does not match or panic.
	g.WriteEvent(0, &shark.Event{
		Protocol: "tls",
		Status:   "decoded",
		Session: map[string]any{
			"SNI":                strings.Repeat("z", 254),
			"Handshake Messages": []map[string]any{{"Type": byte(1)}},
		},
	})
	r.check(t)
}
