package main

// What the sample must produce. The live checks and the offline test both
// use these lists.
var (
	// wantTables are the ClickHouse protocol tables the sample fills.
	wantTables = []string{"http", "dns", "tls", "ssh", "modbus", "iec104", "postgresql"}
	// wantRules are the built-in rule IDs the sample triggers.
	wantRules = map[uint64]string{
		9100001: "DNS overlong name",
		9100003: "TLS on a non-standard port",
		9100006: "cleartext credentials",
		9100007: "ICS write",
	}
)

// intelCSV lists the indicator domain and address of the sample.
const intelCSV = `type,value,source,confidence,tags
domain,` + iocDomain + `,e2e,90,c2
ip,` + "198.51.100.66" + `,e2e,90,c2
`
