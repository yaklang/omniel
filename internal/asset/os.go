package asset

import "strings"

// osFamilies are checked in order: Android before Linux, iOS before macOS.
var osFamilies = []struct{ family, needles string }{
	{"Android", "android"},
	{"iOS", "iphone|ipad"},
	{"macOS", "mac os|macintosh|macbook|imac|darwin"},
	{"Windows", "windows|msft|win64|win32"},
	{"ChromeOS", "cros"},
	{"Linux", "linux|ubuntu|debian|centos|red hat|fedora|alpine|raspbian"},
	{"FreeBSD", "freebsd"},
}

// osFamily names the OS family a hint mentions, "" if none.
func osFamily(s string) string {
	s = strings.ToLower(s)
	for _, f := range osFamilies {
		for _, n := range strings.Split(f.needles, "|") {
			if strings.Contains(s, n) {
				return f.family
			}
		}
	}
	return ""
}

// GuessOS picks an OS family from the hints of a host: the first hint
// naming one wins; TTL is the fallback.
func GuessOS(hints []string) string {
	ttl := ""
	for _, h := range hints {
		if v, ok := strings.CutPrefix(h, "ttl: "); ok {
			ttl = v
			continue
		}
		if f := osFamily(h); f != "" {
			return f
		}
	}
	switch ttl {
	case "128":
		return "Windows (TTL)"
	case "64":
		return "Linux/Unix (TTL)"
	case "255":
		return "Network device (TTL)"
	}
	return ""
}
