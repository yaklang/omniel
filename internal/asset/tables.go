package asset

import (
	"embed"
	"fmt"
	"strconv"
	"strings"
)

// Lookup tables for identity facts, one "key<TAB>value" pair per line;
// data/README.md names their sources and licenses.
//
//go:embed data/*.tsv
var tableFiles embed.FS

var (
	bacnetVendors  = numTable("bacnet_vendors.tsv")
	cipVendors     = numTable("cip_vendors.tsv")
	cipDeviceTypes = numTable("cip_device_types.tsv")
	windows        = table("windows_versions.tsv")
	dhcpOS         = table("dhcp_fingerprints.tsv")
)

func table(name string) map[string]string {
	b, err := tableFiles.ReadFile("data/" + name)
	if err != nil {
		panic(err)
	}
	m := map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "\t")
		if !ok || v == "" || m[k] != "" {
			panic(fmt.Sprintf("asset: %s:%d: want one unique key<TAB>value", name, i+1))
		}
		m[k] = v
	}
	return m
}

func numTable(name string) map[uint64]string {
	m := map[uint64]string{}
	for k, v := range table(name) {
		n, err := strconv.ParseUint(k, 10, 32)
		if err != nil {
			panic(fmt.Sprintf("asset: %s: key %q: %v", name, k, err))
		}
		m[n] = v
	}
	return m
}
