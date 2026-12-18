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
suricata-update --disable-conf disable.conf
suricata -c /etc/suricata/suricata.yaml --af-packet -D
```

With Docker (tested with `jasonish/suricata` 8.0.9):

```sh
docker run -d --name omniel-suricata --net host --cap-add NET_ADMIN --cap-add NET_RAW \
  -v /etc/suricata/suricata.yaml:/etc/suricata/suricata.yaml:ro \
  -v /var/lib/suricata:/var/lib/suricata -v /var/log/suricata:/var/log/suricata \
  jasonish/suricata:latest -c /etc/suricata/suricata.yaml --af-packet
```

Replaying a capture needs an explicit log directory:
`suricata -c suricata.yaml -l /var/log/suricata -r capture.pcap -k none`.
