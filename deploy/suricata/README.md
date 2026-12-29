# Suricata sensor

Suricata reads the capture NIC through its own AF_PACKET fanout group
(`cluster_flow`, so both directions of a flow meet on one thread) and writes
alerts and application-layer anomalies to `eve.json` with Community ID.
`detect.EveReader` follows that file and hands normalized alerts to an
`AlertSink`.

The fanout ID (`OMNIEL_SURICATA_CLUSTER_ID`, e.g. 99) must differ from
Omniel's `capture.fanout_id` on the same interface (default 28525).

```sh
envsubst '${OMNIEL_IFACE} ${OMNIEL_SURICATA_THREADS} ${OMNIEL_SURICATA_CLUSTER_ID} ${OMNIEL_HOME_NET}' \
  < suricata.yaml.tmpl > /etc/suricata/suricata.yaml
cp omniel.rules /etc/suricata/
suricata-update --disable-conf disable.conf --modify-conf modify.conf
suricata -c /etc/suricata/suricata.yaml --af-packet -D
```

With Docker (tested with `jasonish/suricata` 8.0.9):

```sh
docker run -d --name omniel-suricata --net host --cap-add NET_ADMIN --cap-add NET_RAW \
  -v /etc/suricata/suricata.yaml:/etc/suricata/suricata.yaml:ro \
  -v /etc/suricata/omniel.rules:/etc/suricata/omniel.rules:ro \
  -v /var/lib/suricata:/var/lib/suricata -v /var/log/suricata:/var/log/suricata \
  jasonish/suricata:latest -c /etc/suricata/suricata.yaml --af-packet
```

Replaying a capture needs an explicit log directory:
`suricata -c suricata.yaml -l /var/log/suricata -r capture.pcap -k none`.

## Reverse proxies

Behind a reverse proxy every request has the proxy's address. Suricata also
records the last `X-Forwarded-For` address (`xff` in `suricata.yaml.tmpl`), which
Omniel stores as `forwarded_for` and shows with the alert. The proxy must set the
header itself. A client that reaches the sensor's network without a proxy can put
any address there.

## Rules

- `omniel.rules`: gaps in the ET Open rules (time-based SQL injection with
  `SLEEP`/`pg_sleep`, `.git` and `.env` files actually handed out) and the
  pass rule for the outer packets of VXLAN tunnels. Local SIDs use 9200010-9200099.
  Omniel reserves 9200001-9200009 for intel, including file hashes.
- `modify.conf`: lowers hint rules (`ET INFO`) to low severity and limits the
  "suspicious inbound" database rules to outside addresses.
- `disable.conf`: rules that fire on ordinary internal traffic.

When replacing an older `omniel.rules`, update filters for local rules
9200001-9200006 to 9200011-9200016 respectively. The VXLAN rule keeps
9200010. Intel filters need no changes.

VXLAN is decoded on ports 4789 and 8472, so traffic between Kubernetes nodes
running Flannel is inspected as the pods' own connections. Add other ports to
`VXLAN_PORTS`. `HTTP_PORTS` only matters to old rules written for `tcp`; add
the ports your web servers listen on.
