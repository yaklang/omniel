package schema

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Shark reports SNI and certificates but not the ClientHello lists that
// JA3/JA4 hash, so hellos are read from the event's record bytes.

const (
	extSNI         = 0x0000
	extGroups      = 0x000a
	extPointFormat = 0x000b
	extSigAlgs     = 0x000d
	extALPN        = 0x0010
	extVersions    = 0x002b
)

type hello struct {
	version    uint16
	ciphers    []uint16
	exts       []uint16
	groups     []uint16
	points     []uint8
	sigAlgs    []uint16
	versions   []uint16
	alpn       []string
	sni        bool
	serverVers uint16 // ServerHello supported_versions selection
}

var errShort = errors.New("tls: truncated hello")

type reader []byte

func (r *reader) u8() (uint8, bool) {
	if len(*r) < 1 {
		return 0, false
	}
	v := (*r)[0]
	*r = (*r)[1:]
	return v, true
}

func (r *reader) u16() (uint16, bool) {
	if len(*r) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(*r)
	*r = (*r)[2:]
	return v, true
}

func (r *reader) bytes(n int) (reader, bool) {
	if n < 0 || len(*r) < n {
		return nil, false
	}
	v := (*r)[:n]
	*r = (*r)[n:]
	return v, true
}

func (r *reader) vec8() (reader, bool) {
	n, ok := r.u8()
	if !ok {
		return nil, false
	}
	return r.bytes(int(n))
}

func (r *reader) vec16() (reader, bool) {
	n, ok := r.u16()
	if !ok {
		return nil, false
	}
	return r.bytes(int(n))
}

func (r reader) list16() []uint16 {
	out := make([]uint16, 0, len(r)/2)
	for len(r) >= 2 {
		v, _ := r.u16()
		out = append(out, v)
	}
	return out
}

// parseHello reads the first handshake message of a TLS record (5-byte
// header included). want is 1 for ClientHello, 2 for ServerHello.
func parseHello(record []byte, want uint8) (*hello, error) {
	r := reader(record)
	if typ, ok := r.u8(); !ok || typ != 22 {
		return nil, errors.New("tls: not a handshake record")
	}
	if _, ok := r.bytes(4); !ok {
		return nil, errShort
	}
	if typ, ok := r.u8(); !ok || typ != want {
		return nil, fmt.Errorf("tls: handshake type is not %d", want)
	}
	if _, ok := r.bytes(3); !ok {
		return nil, errShort
	}
	h := &hello{}
	var ok bool
	if h.version, ok = r.u16(); !ok {
		return nil, errShort
	}
	if _, ok = r.bytes(32); !ok {
		return nil, errShort
	}
	if _, ok = r.vec8(); !ok {
		return nil, errShort
	}
	if want == 1 {
		suites, ok := r.vec16()
		if !ok {
			return nil, errShort
		}
		h.ciphers = suites.list16()
		if _, ok = r.vec8(); !ok {
			return nil, errShort
		}
	} else {
		suite, ok := r.u16()
		if !ok {
			return nil, errShort
		}
		h.ciphers = []uint16{suite}
		if _, ok = r.u8(); !ok {
			return nil, errShort
		}
	}
	exts, ok := r.vec16()
	if !ok {
		return h, nil // extensions are optional
	}
	for len(exts) >= 4 {
		typ, _ := exts.u16()
		body, ok := exts.vec16()
		if !ok {
			return nil, errShort
		}
		h.exts = append(h.exts, typ)
		h.extension(typ, body, want)
	}
	return h, nil
}

func (h *hello) extension(typ uint16, body reader, want uint8) {
	switch typ {
	case extSNI:
		h.sni = true
	case extGroups:
		v, _ := body.vec16()
		h.groups = v.list16()
	case extPointFormat:
		v, _ := body.vec8()
		h.points = append([]uint8(nil), v...)
	case extSigAlgs:
		v, _ := body.vec16()
		h.sigAlgs = v.list16()
	case extALPN:
		list, _ := body.vec16()
		for len(list) > 0 {
			p, ok := list.vec8()
			if !ok {
				break
			}
			h.alpn = append(h.alpn, string(p))
		}
	case extVersions:
		if want == 2 {
			h.serverVers, _ = body.u16()
			return
		}
		v, _ := body.vec8()
		h.versions = v.list16()
	}
}

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func noGrease(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !grease(v) {
			out = append(out, v)
		}
	}
	return out
}

func joinDec[T uint8 | uint16](vs []T) string {
	var b strings.Builder
	for i, v := range vs {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.FormatUint(uint64(v), 10))
	}
	return b.String()
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// JA3 returns the JA3 hash of a ClientHello.
func (h *hello) JA3() string {
	return md5hex(fmt.Sprintf("%d,%s,%s,%s,%s", h.version,
		joinDec(noGrease(h.ciphers)), joinDec(noGrease(h.exts)),
		joinDec(noGrease(h.groups)), joinDec(h.points)))
}

// JA3S returns the JA3S hash of a ServerHello.
func (h *hello) JA3S() string {
	return md5hex(fmt.Sprintf("%d,%d,%s", h.version, h.ciphers[0], joinDec(h.exts)))
}

func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func hex4(vs []uint16) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(parts, ",")
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func alnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func ja4ALPN(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	a := alpn[0]
	first, last := a[0], a[len(a)-1]
	if alnum(first) && alnum(last) {
		return string([]byte{first, last})
	}
	x := hex.EncodeToString([]byte(a))
	return string([]byte{x[0], x[len(x)-1]})
}

// JA4 returns the JA4 fingerprint of a ClientHello carried over TCP.
func (h *hello) JA4() string {
	version := h.version
	if vs := noGrease(h.versions); len(vs) > 0 {
		version = slices.Max(vs)
	}
	sni := "i"
	if h.sni {
		sni = "d"
	}
	ciphers := noGrease(h.ciphers)
	exts := noGrease(h.exts)
	a := fmt.Sprintf("t%s%s%02d%02d%s", ja4Version(version), sni,
		min(len(ciphers), 99), min(len(exts), 99), ja4ALPN(h.alpn))

	slices.Sort(ciphers)
	var sorted []uint16
	for _, e := range exts {
		if e != extSNI && e != extALPN {
			sorted = append(sorted, e)
		}
	}
	slices.Sort(sorted)
	c := hex4(sorted)
	if sigs := noGrease(h.sigAlgs); len(sigs) > 0 && c != "" {
		c += "_" + hex4(sigs)
	}
	return a + "_" + hash12(hex4(ciphers)) + "_" + hash12(c)
}
