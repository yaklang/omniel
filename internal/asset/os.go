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

// osRank orders OS evidence by what names it, strongest first: the
// Windows version NTLM reports, SMB's native OS, a known DHCP fingerprint;
// other hints rank 3, then User-Agent platforms and TTL.
var osRank = map[string]int{"ntlm Version": 0, "smb": 1, "dhcp Parameter Request List": 2, "ua": 4, "ttl": 5}

var ttlOS = map[string]string{"128": "Windows (TTL)", "64": "Linux/Unix (TTL)", "255": "Network device (TTL)"}

// GuessOS picks the OS of a host from its hints and claims: the best
// ranked by osRank, the first of equals. source is the hint or fact the
// guess rests on.
func GuessOS(hints []string, claims []Claim) (os, source string) {
	best := len(osRank) + 1
	consider := func(by, v, src string) {
		r, ok := osRank[by]
		if !ok {
			r = 3
		}
		if v != "" && r < best {
			best, os, source = r, v, src
		}
	}
	for _, c := range claims {
		if c.Attribute == "os" {
			consider(c.Source, c.Value, c.Source+": "+c.Evidence)
		}
	}
	for _, h := range hints {
		by, v, _ := strings.Cut(h, ": ")
		if by == "ttl" {
			consider(by, ttlOS[v], h)
		} else {
			consider(by, osFamily(h), h)
		}
	}
	return os, source
}
