package platform

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

func number(v any) (int64, bool) {
	n, err := strconv.ParseInt(fmt.Sprint(v), 10, 64)
	return n, err == nil
}
func str(v any) string { s, _ := v.(string); return s }
func put(m object, k, v string) {
	if strings.TrimSpace(v) != "" {
		m[k] = v
	}
}

var sensitive = regexp.MustCompile(`(?i)(bearer[[:space:]]|cookie:|authorization:|(?:token|password|api[_-]?key|secret)=)`)
var authority = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*")
var dnsType = map[int64]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 46: "RRSIG", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
var dnsResult = map[int64]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
var tlsVersion = map[int64]string{768: "SSL 3.0", 769: "TLS 1.0", 770: "TLS 1.1", 771: "TLS 1.2", 772: "TLS 1.3"}

// Only copy fields explicitly defined by the traffic protocol.
func fields(proto string, in object) object {
	out := object{}
	copyText := func(keys ...string) {
		for i := 0; i < len(keys); i += 2 {
			put(out, keys[i+1], str(in[keys[i]]))
		}
	}
	switch proto {
	case "dns":
		copyText("query", "query")
		for k, name := range map[string]string{"qtype": "type", "rcode": "rcode"} {
			if s := str(in[k]); s != "" {
				out[name] = s
				continue
			}
			n, ok := number(in[k])
			if !ok {
				continue
			}
			labels := dnsType
			if k == "rcode" {
				labels = dnsResult
				if in["answered"] == false && n == 0 {
					continue
				}
			} else if n <= 0 {
				continue
			}
			if label := labels[n]; label != "" {
				out[name] = label
			} else {
				out[name] = n
			}
		}
		var answers []string
		switch a := in["answers"].(type) {
		case []string:
			for _, v := range a {
				if v != "" {
					answers = append(answers, v)
				}
			}
		case []any:
			for _, v := range a {
				if str(v) != "" {
					answers = append(answers, str(v))
				}
			}
		}
		if len(answers) > 0 {
			out["answers"] = answers
		}
	case "http":
		if m := str(in["method"]); letters.MatchString(m) {
			out["method"] = m
		}
		if h := str(in["host"]); siteName.MatchString(h) {
			out["host"] = h
		}
		path, _, _ := strings.Cut(str(in["uri"]), "?")
		path, _, _ = strings.Cut(path, "#")
		path = authority.ReplaceAllString(path, "")
		if strings.HasPrefix(path, "/") && !controls.MatchString(path) {
			out["path"] = path
		}
		if ua := str(in["user_agent"]); !controls.MatchString(ua) && !strings.ContainsAny(ua, "?#") {
			put(out, "userAgent", ua)
		}
		for k, name := range map[string]string{"status_code": "status", "req_body_len": "requestBytes", "resp_body_len": "responseBytes"} {
			if n, ok := number(in[k]); ok && (n > 0 || n == 0 && name != "status") {
				out[name] = n
			}
		}
	case "tls":
		copyText("sni", "serverName", "ja3", "ja3", "ja4", "ja4", "ja3s", "ja3s", "subject", "certificateSubject", "issuer", "certificateIssuer")
		if s := str(in["version"]); s != "" {
			out["version"] = s
		} else if n, ok := number(in["version"]); ok && n > 0 {
			v := tlsVersion[n]
			if v == "" {
				v = fmt.Sprintf("0x%04x", n)
			}
			out["version"] = v
		}
	case "ssh":
		copyText("client", "clientVersion", "server", "serverVersion", "host_key_fp", "hostKeyFingerprint")
	case "smb":
		copyText("command", "operation", "operation", "operation", "resource", "share", "file_name", "fileName", "status", "status")
	case "kerberos":
		copyText("client", "client", "service", "service")
		put(out, "messageType", strings.Trim(str(in["request"])+"/"+str(in["reply"]), "/"))
		if n, ok := number(in["error_code"]); ok && n != 0 {
			out["error"] = n
		}
	case "ntlm":
		copyText("user", "user", "domain", "domain", "workstation", "workstation", "target_name", "targetName")
	}
	for k, v := range out {
		if s, ok := v.(string); ok && (controls.MatchString(s) || sensitive.MatchString(s)) {
			delete(out, k)
		}
	}
	return out
}
