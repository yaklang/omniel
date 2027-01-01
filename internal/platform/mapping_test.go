package platform

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/api"
)

type memoryStore struct {
	api.Store
	alerts []api.Alert
	flows  []api.Flow
	logs   []api.ProtocolLog
	totals api.RequestTotals
	asked  api.RequestFilter
}

func (m *memoryStore) QueryRequests(_ context.Context, f api.RequestFilter) (api.RequestTotals, error) {
	m.asked = f
	return m.totals, nil
}

func (m *memoryStore) QueryAlerts(_ context.Context, f api.AlertFilter) (api.AlertPageResult, error) {
	var rows []api.Alert
	for _, a := range m.alerts {
		if a.TimestampNs >= f.StartNs && a.TimestampNs <= f.EndNs {
			rows = append(rows, a)
		}
	}
	lo := min(len(rows), (f.Page-1)*f.PageSize)
	return api.AlertPageResult{PageResult: api.PageResult[api.Alert]{Total: len(rows), Items: rows[lo:min(len(rows), lo+f.PageSize)]}}, nil
}
func (m *memoryStore) QueryFlows(context.Context, api.FlowFilter) (api.PageResult[api.Flow], error) {
	return api.PageResult[api.Flow]{Items: m.flows, Total: len(m.flows)}, nil
}
func (m *memoryStore) QueryProtocols(context.Context, api.ProtocolFilter) (api.PageResult[api.ProtocolLog], error) {
	return api.PageResult[api.ProtocolLog]{Items: m.logs, Total: len(m.logs)}, nil
}

func equalJSON(t *testing.T, got, want object) {
	t.Helper()
	b, _ := json.Marshal(got)
	var normalized object
	if json.Unmarshal(b, &normalized) != nil || !reflect.DeepEqual(normalized, want) {
		t.Fatalf("got %s, want %v", b, want)
	}
}

// Expected objects were generated from these inputs with the Python
// finding, map_session and map_record functions, using documentation IPs.
func TestForwarderParity(t *testing.T) {
	b, err := os.ReadFile("testdata/forwarder.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Query  json.RawMessage
		Events []struct {
			Alert    api.Alert
			Logs     []api.ProtocolLog
			Expected object
		}
		Sessions []struct {
			Input    api.Flow
			Expected object
		}
		Records []struct {
			Input    api.ProtocolLog
			Expected object
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	q, err := parseQuery(fixture.Query)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range fixture.Events {
		a := v.Alert
		n, raise := level(a, config{Least: 3})
		r := round{store: &memoryStore{logs: v.Logs}, cache: map[lookupKey]connection{}}
		equalJSON(t, r.finding(context.Background(), a, identity(a), n, raise), v.Expected)
	}
	for _, v := range fixture.Sessions {
		equalJSON(t, q.session(v.Input), v.Expected)
	}
	for _, v := range fixture.Records {
		equalJSON(t, q.record(v.Input), v.Expected)
	}
}

func TestDirectionAndPrivacy(t *testing.T) {
	a := api.Alert{Source: "rule", Type: "alert", Signature: "rule", SrcIP: "8.8.8.8", DstIP: "192.0.2.2", SrcPort: 34444, Transport: "tcp", CommunityID: "cid", Detail: "Cookie: FAKE; SELECT FAKE; ?token=FAKE"}
	log := api.ProtocolLog{SrcIP: a.SrcIP, SrcPort: a.SrcPort, Protocol: "http", Fields: object{"status_code": 200, "host": "example.org", "uri": "/?token=FAKE", "body": "FAKE", "cookie": "FAKE", "authorization": "FAKE"}}
	flow := api.Flow{SrcIP: a.SrcIP, SrcPort: a.SrcPort, TCPFlagsS2C: 0x1a}
	for i, tc := range []struct {
		logs      []api.ProtocolLog
		flows     []api.Flow
		direction int
	}{
		{nil, nil, 0}, {[]api.ProtocolLog{log}, nil, 1}, {nil, []api.Flow{flow}, 1}, {[]api.ProtocolLog{log}, []api.Flow{{SrcIP: a.DstIP}}, 0},
		{nil, []api.Flow{{SrcIP: a.SrcIP, SrcPort: a.SrcPort, TCPFlagsS2C: 0x12}}, 0},
	} {
		r := round{store: &memoryStore{logs: tc.logs, flows: tc.flows}, cache: map[lookupKey]connection{}}
		v := r.finding(context.Background(), a, identity(a), 4, true)
		b, _ := json.Marshal(v)
		if strings.Contains(string(b), "FAKE") || v["evidences"].([]object)[0]["connection_info"].(object)["direction_id"] != tc.direction {
			t.Fatalf("case %d", i)
		}
	}
	for _, transport := range []string{"udp", "icmp"} {
		a.Transport = transport
		r := round{}
		_ = r.finding(context.Background(), a, identity(a), 4, true)
	}
}

func TestForwardedRequest(t *testing.T) {
	a := api.Alert{Source: "rule", Type: "alert", Signature: "rule", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 34444, Transport: "tcp", CommunityID: "cid", XFF: "8.8.8.8"}
	log := api.ProtocolLog{SrcIP: a.SrcIP, SrcPort: a.SrcPort, Protocol: "http", Fields: object{"status_code": 200, "host": "example.org"}}
	reply := a
	reply.SrcIP, reply.DstIP, reply.SrcPort = a.DstIP, a.SrcIP, 80
	direct := a
	direct.XFF = ""
	for name, tc := range map[string]struct {
		alert     api.Alert
		logs      []api.ProtocolLog
		direction int
		request   object
	}{
		"proxy opened it": {a, []api.ProtocolLog{log}, 3, object{"x_forwarded_for": []any{"8.8.8.8"}, "url": map[string]any{"hostname": "example.org"}}},
		"not answered":    {a, nil, 0, object{"x_forwarded_for": []any{"8.8.8.8"}}},
		"reply":           {reply, []api.ProtocolLog{log}, 0, object{"x_forwarded_for": []any{"8.8.8.8"}}},
		"no client named": {direct, []api.ProtocolLog{log}, 0, nil},
	} {
		r := round{store: &memoryStore{logs: tc.logs}, cache: map[lookupKey]connection{}}
		evidence := r.finding(context.Background(), tc.alert, identity(tc.alert), 4, true)["evidences"].([]object)[0]
		if evidence["connection_info"].(object)["direction_id"] != tc.direction {
			t.Errorf("%s: direction %v", name, evidence["connection_info"])
		}
		request, _ := evidence["http_request"].(object)
		equalJSON(t, request, tc.request)
	}
}

func TestSiteOfReusedConnection(t *testing.T) {
	const ms = int64(time.Millisecond)
	a := api.Alert{SrcIP: "10.0.0.1", SrcPort: 34444}
	request := func(at int64, host string) api.ProtocolLog {
		return api.ProtocolLog{SrcIP: a.SrcIP, SrcPort: a.SrcPort, Protocol: "http", TimestampNs: at, Fields: object{"status_code": 200, "host": host}}
	}
	for at, want := range map[int64]string{900 * ms: "", 1000 * ms: "a.example", 1900 * ms: "a.example", 1995 * ms: "b.example", 2500 * ms: "b.example", 9000 * ms: "c.example"} {
		c := connection{logs: []api.ProtocolLog{request(3000*ms, "c.example"), request(1000*ms, "a.example"), request(2000*ms, "b.example")}}
		a.TimestampNs = at
		if _, host, _ := c.opened(a); host != want {
			t.Errorf("alert at %d ms: got %s, want %s", at/ms, host, want)
		}
	}
	a.TimestampNs = 0
	if _, host, _ := (connection{logs: []api.ProtocolLog{request(ms*100, "a.example"), request(ms*200, "a.example")}}).opened(a); host != "a.example" {
		t.Errorf("only site of the connection: got %q", host)
	}
}

func TestIndicatorPolicy(t *testing.T) {
	for _, tc := range []struct {
		feed, origin string
		raised       bool
		level        int
	}{
		{feedName, "manual", true, 4}, {feedName, "confirmed", true, 4}, {feedName, "blocked", false, 3}, {"other", "manual", false, 3},
	} {
		detail, _ := json.Marshal(object{"feed": tc.feed, "source": "openxdr:" + tc.origin, "tags": []string{"severity:4"}})
		a := api.Alert{Source: "intel", Type: "alert", SeverityNum: 2, Detail: string(detail)}
		n, raised := level(a, config{Least: 5})
		if n != tc.level || raised != tc.raised {
			t.Error(tc)
		}
	}
}

func TestTrafficContract(t *testing.T) {
	store := &memoryStore{}
	s := New(t.TempDir(), "test", true, store, nil, nil)
	input := "{\"version\":1,\"address\":\"192.0.2.5\",\"view\":\"sessions\",\"from\":\"2026-01-01T00:00:00Z\",\"to\":\"2026-01-01T01:00:00Z\"}"
	token := "FAKE-read-only"
	call := func(auth, body string, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", "https://sensor.example/v1/query", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		s.traffic(w, req)
		if w.Code != want || strings.Contains(w.Body.String(), token) {
			t.Fatalf("traffic status %d, want %d", w.Code, want)
		}
	}
	call(token, input, 404)
	s.lookup.Store(&token)
	call("FAKE-other", input, 401)
	call(token, input, 200)
	for _, bad := range []string{input + "{}", strings.Replace(input, "01:00:00", "01:00:00.000000001", 1), strings.Replace(input, "{", "{\"version\":1,", 1), strings.Replace(input, "{", "{\"unknown\":1,", 1), strings.Replace(input, "{", "{\"limit\":null,", 1)} {
		call(token, bad, 400)
	}
	store.flows = []api.Flow{{Probe: "a"}, {Probe: "b"}}
	call(token, input, 503)
	for i := 0; i < 4; i++ {
		s.slots <- struct{}{}
	}
	call(token, input, 429)
	call("FAKE-other", input, 401)
	if len(answer("records", []object{{"v": strings.Repeat("x", 1<<20)}}, false)) >= 1<<20 {
		t.Fatal("answer too large")
	}
}

func TestTrafficActivity(t *testing.T) {
	store := &memoryStore{totals: api.RequestTotals{Forwarded: api.RequestCount{Requests: 9, Paths: 7, Sites: 2, Status2: 1, Status3: 1, Status4: 6, Status5: 1, FirstNs: 1e9, LastNs: 2e9}}}
	s := New(t.TempDir(), "test", true, store, nil, nil)
	token := "FAKE-read-only"
	s.lookup.Store(&token)
	call := func(extra string) (int, string) {
		req := httptest.NewRequest("POST", "https://sensor.example/v1/query", strings.NewReader(`{"version":1,"address":"203.0.113.7","from":"2026-01-01T00:00:00Z","to":"2026-01-01T01:00:00Z",`+extra+`}`))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.traffic(w, req)
		return w.Code, w.Body.String()
	}
	code, body := call(`"view":"activity","via":["::ffff:192.0.2.1"]`)
	want := `{"activity":{"forwarded":{"first":"1970-01-01T00:00:01Z","last":"1970-01-01T00:00:02Z","paths":7,"requests":9,"sites":2,"status2xx":1,"status3xx":1,"status4xx":6,"status5xx":1}},"truncated":false,"version":1}`
	if code != 200 || body != want {
		t.Fatalf("got %d %s", code, body)
	}
	if store.asked.Client != "203.0.113.7" || !reflect.DeepEqual(store.asked.Proxies, []string{"192.0.2.1"}) || store.asked.EndNs-store.asked.StartNs != int64(time.Hour) {
		t.Fatalf("asked %+v", store.asked)
	}
	if code, _ := call(`"view":"activity"`); code != 200 || store.asked.Proxies != nil {
		t.Fatalf("direct only: %d %+v", code, store.asked)
	}
	for _, bad := range []string{
		`"view":"activity","via":["proxy.example"]`, `"view":"activity","via":[null]`, `"view":"activity","via":"192.0.2.1"`,
		`"view":"activity","via":["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4","192.0.2.5","192.0.2.6","192.0.2.7","192.0.2.8","192.0.2.9"]`,
		// A filter this view does not apply must not be ignored, nor via by the others.
		`"view":"activity","peer":"192.0.2.1"`, `"view":"activity","protocol":"http"`, `"view":"activity","communityId":"1:x"`, `"view":"activity","limit":5`,
		`"view":"sessions","via":["192.0.2.1"]`, `"view":"records","via":[]`,
	} {
		if code, _ := call(bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
}

func TestActivityExpires(t *testing.T) {
	a := activity{}
	now := time.Now()
	a.add(now, 1)
	a.add(now.Add(-25*time.Hour), 2)
	if a.view(now).Count != 1 {
		t.Fatal("old activity counted")
	}
}

func TestOnlyTrustedIndicatorSourcesOverrideThreshold(t *testing.T) {
	for _, source := range []string{"other:manual", "openxdr:unrecognized", "other:blocked"} {
		raw, _ := json.Marshal(object{"feed": feedName, "source": source, "tags": []string{"severity:5"}})
		a := api.Alert{Source: "intel", Type: "alert", SeverityNum: 2, Detail: string(raw)}
		if n, raise := level(a, config{Least: 4}); n != 3 || raise {
			t.Errorf("untrusted indicator source %q", source)
		}
	}
}
