# ics-honeynet-analysis

A **low-interaction Modbus/TCP honeypot** plus an analysis pipeline that turns
its logs into threat intel about who is probing industrial control ports.

The honeypot speaks just enough Modbus to look like a reachable PLC — it
parses the MBAP header and function code, returns plausible canned responses,
and logs every request as structured JSON. It emulates no real process logic
and exposes no control capability; the goal is to **observe and attribute OT
reconnaissance**, safely.

## Safety & scope

This is a *honeypot*, a defensive tool. It never connects to real equipment,
issues no real control commands, and should be run on an isolated network
segment or cloud host you own. Deploy it where you are authorised to, and treat
captured source addresses as sensitive.

## Components

```
  modbus.py    low-interaction server: parse_request / build_response (pure,
               tested) + a threaded TCP listener that logs to JSONL
  analyze.py   profile each source IP; flag likely scanners
  report.py    Markdown report
  cli.py       `ics-honeynet serve` and `ics-honeynet analyze`
```

Protocol parsing and response construction are pure functions, so the Modbus
logic is unit-tested without sockets; a separate test exercises the real
threaded server over loopback.

## Run the honeypot

```bash
pip install -e ".[dev]"
ics-honeynet serve --host 0.0.0.0 --port 5020 --log interactions.jsonl
```

Port `5020` by default so it runs without root. To masquerade on the real
Modbus port 502, forward it at the firewall/`iptables` rather than running as
root:

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 502 -j REDIRECT --to-port 5020
```

Point a Modbus client at it to see it respond (e.g. `pymodbus` console, or
`modbus-cli`), then watch `interactions.jsonl` fill.

## Analyse the capture

```bash
ics-honeynet analyze --log interactions.jsonl --report-out report.md
```

Sample output over the shipped fixture:

```
- Total requests: 8
- Unique sources: 2
- Malformed / non-Modbus probes: 1
- Likely scanners: 1
```

### Scanner heuristic

A source is flagged when it exercises **≥ 4 distinct function codes** or sweeps
**≥ 20 distinct registers** in its session — behaviour that fits an enumeration
tool walking the device, not a real integration that reads the same few
registers on a loop. The threshold lives in `SourceProfile.looks_like_scan`;
tune it to your environment.

## Log format

One JSON object per request:

```json
{"timestamp": "2026-01-01T09:15:02+00:00", "src_ip": "203.0.113.9", "src_port": 40003,
 "unit_id": 1, "function_code": 3, "function": "read_holding_registers",
 "fields": {"start_address": 0, "quantity": 125}, "raw_hex": "00010000000601030000007d"}
```

Malformed / non-Modbus probes are logged with `"malformed": true` and the raw
hex, which is often where the interesting scanner fingerprinting lives.

## Roadmap

- S7comm (Siemens) and EtherNet/IP listeners alongside Modbus
- GeoIP + ASN enrichment of source addresses
- Export flagged sources as STIX indicators

## License

MIT — see [LICENSE](LICENSE).
