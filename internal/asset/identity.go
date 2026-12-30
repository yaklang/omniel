package asset

import (
	"fmt"
	"strconv"
	"strings"
)

// Identity facts are fields a host reported about itself, kept as
// "<protocol> <field>: <value>" with the field named as shark names it.
// Conclusions (claims) are drawn from them when reading, so every claim
// names the protocol field it rests on, and updated lookup tables relabel
// hosts already stored.

// fact records a field the host reported about itself.
func (h *Host) fact(proto, field, value string) {
	if h != nil {
		h.Identity = addFact(h.Identity, proto, field, value)
	}
}

func addFact(set []string, proto, field, value string) []string {
	value = strings.TrimSpace(printable(value))
	if value == "" || len(value) > maxValueBytes {
		return set
	}
	prefix := proto + " " + field + ": "
	return addBounded(set, prefix+value, len(prefix)+maxValueBytes, false)
}

// text reads a shark field value as text, numbers in decimal.
func text(v any) string {
	if n, ok := num(v); ok {
		return strconv.FormatUint(n, 10)
	}
	return str(v)
}

// deviceFields are the Session fields naming the device that sent them,
// in the answers device() is called for.
var deviceFields = map[string][]string{
	// I-Am, and ReadProperty answers for the device object.
	"bacnet": {"Device Instance", "Vendor ID", "Object Name", "Model Name", "Firmware Revision", "Application Software Version", "Location", "Vendor Name"},
	// Read Device Identification (FC 43 / MEI 14) responses.
	"modbus": {"Vendor Name", "Product Code", "Major Minor Revision", "Product Name", "Model Name", "User Application Name"},
	// Read SZL responses: module identification (0x0011), component identification (0x001C).
	"s7comm": {"Manufacturer ID", "Order Number", "Module Type Name", "Firmware Version", "PLC Name", "Module Name", "Serial Number", "Plant Identification", "Location"},
	// ListIdentity responses.
	"enip": {"Vendor ID", "Device Type", "Product Code", "Product Name", "Revision", "Serial Number"},
}

// device records the fields of an answer that has any, for its sender:
// the source host, or the sub-device behind it. Most Modbus and S7 answers
// have none and leave the inventory alone.
func device(m *msg) {
	for _, k := range deviceFields[m.e.Protocol] {
		v, ok := m.e.Session[k]
		switch {
		case !ok:
		case m.sub != nil:
			m.sub.Identity = addFact(m.sub.Identity, m.e.Protocol, k, text(v))
		default:
			m.host(m.src).fact(m.e.Protocol, k, text(v))
		}
	}
}

func enip(m *msg) {
	if str(m.e.Session["Role"]) == "ListIdentity Response" {
		device(m)
	}
}

func ldap(m *msg) { ntlm(m, m.e.Session["Authentication"]) }

// ntlm reads the NTLMSSP metadata SMB, HTTP and LDAP carry. CHALLENGE and
// AUTHENTICATE each carry their sender's own Windows version. Target info
// describes the server: only its CHALLENGE names the sender with it (the
// client's AUTHENTICATE echoes it inside the NTLMv2 response). Workstation
// is the client's claim in AUTHENTICATE.
func ntlm(m *msg, v any) {
	auth, _ := v.(map[string]any)
	if mech, ok := auth["Mechanism"].(map[string]any); ok {
		auth = mech
	}
	if str(auth["Protocol"]) != "NTLMSSP" {
		return
	}
	m.name(m.src, str(auth["Workstation"]))
	h := m.host(m.src)
	h.fact("ntlm", "Version", str(auth["Version"]))
	info, _ := auth["Target Info"].(map[string]any)
	if h == nil || str(auth["Message Name"]) != "CHALLENGE" || info == nil {
		return
	}
	names := []string{str(info["NetBIOS Computer Name"]), str(info["DNS Computer Name"])}
	for i, k := range []string{"NetBIOS Computer Name", "DNS Computer Name"} {
		h.fact("ntlm", k, names[i])
		m.name(m.src, names[i])
	}
	// A server outside a domain reports its own name as the domain.
	for _, k := range []string{"NetBIOS Domain Name", "DNS Domain Name"} {
		if d := str(info[k]); !strings.EqualFold(d, names[0]) && !strings.EqualFold(d, names[1]) {
			h.fact("ntlm", k, d)
		}
	}
}

// Claim is a conclusion about a host and the identity fact it rests on.
type Claim struct {
	Attribute string `json:"attribute"` // see claimRules
	Value     string `json:"value"`
	Source    string `json:"source"`   // "<protocol> <field>"
	Evidence  string `json:"evidence"` // the field's value as observed
}

type claimRule struct {
	source, attribute string
	read              func(string) string // nil keeps the value; "" makes no claim
}

// claimRules turn facts into claims. A source may support several
// attributes; facts without a rule are kept but claim nothing.
var claimRules = func() map[string][]claimRule {
	m := map[string][]claimRule{}
	for _, r := range []claimRule{
		{"ntlm Version", "os", windowsRelease},
		{"ntlm NetBIOS Computer Name", "hostname", nil},
		{"ntlm DNS Computer Name", "hostname", nil},
		{"ntlm NetBIOS Domain Name", "domain", nil},
		{"ntlm DNS Domain Name", "domain", nil},
		{"dhcp Parameter Request List", "dhcp_fingerprint", nil},
		{"dhcp Parameter Request List", "os", lookup(dhcpOS)},
		{"dhcp Client FQDN", "hostname", nil},
		{"dhcp Client FQDN", "domain", fqdnDomain},

		{"bacnet Device Instance", "device_id", nil},
		{"bacnet Vendor ID", "vendor", lookupNum(bacnetVendors)},
		{"bacnet Object Name", "device_name", nil},
		{"bacnet Model Name", "model", nil},
		{"bacnet Firmware Revision", "firmware", nil},
		{"bacnet Application Software Version", "software", nil},
		{"bacnet Location", "location", nil},
		{"bacnet Vendor Name", "vendor", nil},

		{"modbus Vendor Name", "vendor", nil},
		{"modbus Product Code", "model", nil},
		{"modbus Product Name", "model", nil},
		{"modbus Model Name", "model", nil},
		{"modbus Major Minor Revision", "firmware", nil},
		{"modbus User Application Name", "software", nil},

		{"s7comm Manufacturer ID", "vendor", lookupNum(profibusVendors)},
		{"s7comm Order Number", "model", nil},
		{"s7comm Module Type Name", "model", nil},
		{"s7comm Firmware Version", "firmware", nil},
		{"s7comm PLC Name", "device_name", nil},
		{"s7comm Module Name", "device_name", nil},
		{"s7comm Serial Number", "serial", nil},
		{"s7comm Plant Identification", "location", nil},
		{"s7comm Location", "location", nil},

		{"enip Vendor ID", "vendor", lookupNum(cipVendors)},
		{"enip Device Type", "device_type", lookupNum(cipDeviceTypes)},
		{"enip Product Code", "product_code", nil},
		{"enip Product Name", "model", nil},
		{"enip Revision", "firmware", nil},
		{"enip Serial Number", "serial", hex32},
	} {
		m[r.source] = append(m[r.source], r)
	}
	return m
}()

// profibusVendors holds the one PROFIBUS/PROFINET manufacturer ID S7 PLCs
// report; see data/README.md.
var profibusVendors = map[uint64]string{0x002a: "Siemens"}

// Claims draws the claims of a host's identity facts, in fact order.
func Claims(identity []string) []Claim {
	var out []Claim
	for _, f := range identity {
		k, v, ok := strings.Cut(f, ": ")
		if !ok {
			continue
		}
		for _, r := range claimRules[k] {
			value := v
			if r.read != nil {
				value = r.read(v)
			}
			if value != "" {
				out = append(out, Claim{Attribute: r.attribute, Value: value, Source: k, Evidence: v})
			}
		}
	}
	return out
}

func lookup(t map[string]string) func(string) string {
	return func(k string) string { return t[k] }
}

func lookupNum(t map[uint64]string) func(string) string {
	return func(k string) string {
		n, err := strconv.ParseUint(k, 10, 32)
		if err != nil {
			return ""
		}
		return t[n]
	}
}

// windowsRelease names the release of an NTLM version, by build when the
// table knows it, else by major.minor. Build 0 is no Windows release.
func windowsRelease(v string) string {
	if strings.HasSuffix(v, ".0") {
		return ""
	}
	if r := windows[v]; r != "" {
		return r
	}
	if i := strings.LastIndexByte(v, '.'); i > 0 {
		return windows[v[:i]]
	}
	return ""
}

func fqdnDomain(name string) string {
	_, d, _ := strings.Cut(strings.TrimSuffix(name, "."), ".")
	return d
}

func hex32(v string) string {
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("0x%08x", n)
}
