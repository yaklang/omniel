// Package intel matches threat indicators on decoded events and closed flows.
package intel

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type Indicator struct {
	Feed       string    `json:"feed"` // name in the configuration, no feed content changes it
	Type       string    `json:"type"`
	Value      string    `json:"value"`
	Source     string    `json:"source"`
	Confidence int       `json:"confidence"`
	Tags       []string  `json:"tags"`
	Expires    time.Time `json:"expires"`
	ValidFrom  time.Time `json:"valid_from"`
}

func (i *Indicator) active(now time.Time) bool {
	return !now.Before(i.ValidFrom) && (i.Expires.IsZero() || now.Before(i.Expires))
}

// Keep overlapping indicators (including different validity windows).
type entry struct {
	Indicator
	next *entry
}

type index struct {
	hosts      map[netip.Addr]*entry
	v4, v6     *prefixNode
	domains    [254]map[string]*entry // skip suffix lengths absent from the feed
	hasDomains bool
	urls       map[urlKey]*entry
	hashes     map[string]map[string]*entry
	count      int
	size       int // estimated bytes, see grow
	limit      int // of size, 0 for none
}

// Estimated memory of an indicator with its map or trie nodes, and of a tag.
// Their text is bounded by the size of the feed.
const (
	indicatorSize = 256
	tagSize       = 16
)

var errIndexSize = errors.New("indicators exceed the memory limit of a remote feed")

// grow accounts for n more bytes, before they are allocated where possible.
func (x *index) grow(n int) error {
	x.size += n
	if x.limit > 0 && x.size > x.limit {
		return errIndexSize
	}
	return nil
}

func insert[K comparable](m *map[K]*entry, key K, e *entry) {
	if *m == nil {
		*m = make(map[K]*entry)
	}
	e.next = (*m)[key]
	(*m)[key] = e
}

var digestLength = map[string]int{"ja3": 32, "ja3s": 32, "md5": 32, "sha1": 40, "sha256": 64, "cert_sha256": 64}
var ja4Pattern = regexp.MustCompile(`^[tqd][a-z0-9]{2}[di][0-9]{4}[a-zA-Z0-9]{2}_[a-f0-9]{12}_[a-f0-9]{12}$`)

func knownType(t string) bool {
	return t == "ip" || t == "cidr" || t == "domain" || t == "url" || t == "ja4" || digestLength[t] != 0
}

func (x *index) add(i Indicator) error {
	i.Type = strings.ToLower(strings.TrimSpace(i.Type))
	i.Value = strings.TrimSpace(i.Value)
	if !i.Expires.IsZero() && !i.ValidFrom.IsZero() && !i.ValidFrom.Before(i.Expires) {
		return errors.New("invalid indicator validity window")
	}
	if i.Source == "" || i.Confidence < 0 || i.Confidence > 100 || i.Value == "" {
		return errors.New("invalid IOC metadata or empty value")
	}
	if err := x.grow(indicatorSize); err != nil {
		return err
	}
	e := &entry{Indicator: i}
	v := i.Value
	switch i.Type {
	case "ip", "cidr":
		if addr, err := netip.ParseAddr(v); err == nil && addr.Zone() == "" && i.Type == "ip" {
			insert(&x.hosts, addr.Unmap(), e)
			break
		}
		p, err := netip.ParsePrefix(v)
		if err != nil || p.Addr().Is4In6() && p.Bits() < 96 {
			return errors.New("invalid IP or prefix")
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		e.Type = "cidr"
		root := &x.v6
		if p.Addr().Is4() {
			root = &x.v4
		}
		addPrefix(root, p.Masked(), e)
	case "domain":
		d := domain(v)
		if d == "" || len(d) > 253 || strings.ContainsAny(d, " *:/\\\t\r\n") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
			return errors.New("invalid domain")
		}
		insert(&x.domains[len(d)], d, e)
		x.hasDomains = true
	case "url":
		k, ok := absoluteURL(v)
		if !ok {
			return errors.New("invalid HTTP(S) URL")
		}
		insert(&x.urls, k, e)
	default:
		if i.Type == "ja4" {
			if !ja4Pattern.MatchString(v) {
				return errors.New("invalid JA4")
			}
		} else {
			if len(v) != digestLength[i.Type] {
				return fmt.Errorf("invalid digest or unknown IOC type %q", i.Type)
			}
			if _, err := hex.DecodeString(v); err != nil {
				return errors.New("invalid hex digest")
			}
			v = strings.ToLower(v)
		}
		if x.hashes == nil {
			x.hashes = make(map[string]map[string]*entry)
		}
		m := x.hashes[i.Type]
		insert(&m, v, e)
		x.hashes[i.Type] = m
	}
	x.count++
	return nil
}

func domain(v string) string { return strings.ToLower(strings.TrimSuffix(v, ".")) }

// Separate authority and request target so origin-form requests need no
// URL parsing or concatenation. Keep path escapes and the raw query intact.
type urlKey struct{ scheme, host, target string }

func authority(host, scheme string) string {
	if scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	} else {
		host = strings.TrimSuffix(host, ":443")
	}
	if i := strings.LastIndexByte(host, ':'); i > 0 && host[i-1] == '.' {
		host = host[:i-1] + host[i:]
	}
	return domain(host)
}

func absoluteURL(v string) (urlKey, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return urlKey{}, false
	}
	return urlKey{u.Scheme, authority(u.Host, u.Scheme), u.RequestURI()}, true
}

// targetHost extracts the observed authority and normalized domain name from
// an absolute-form request target or a CONNECT authority-form target.
func targetHost(method, target string) (observed, name string) {
	if target == "" || target[0] == '/' || target == "*" {
		return "", ""
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return "", ""
		}
		if h := domain(u.Hostname()); h != "" {
			return u.Host, h
		}
		return "", ""
	}
	if method == "CONNECT" {
		u, err := url.Parse("http://" + target)
		if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return "", ""
		}
		if h := domain(u.Hostname()); h != "" {
			return target, h
		}
	}
	return "", ""
}
