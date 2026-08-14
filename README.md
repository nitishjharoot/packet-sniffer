# Packet Sniffer

![Packet Sniffer screenshot](screenshot.png)

A packet sniffer built on Scapy — protocol breakdown, filtering, and traffic statistics (top talkers, top ports, DNS queries seen, plaintext HTTP hosts flagged). Works on live traffic or a saved `.pcap` file.

## How it works

- **`parser.py`** — converts raw Scapy packets into a plain `PacketInfo` record (protocol, addresses, ports, flags), plus two protocol-aware extras: pulling the queried domain out of DNS packets, and the `Host` header out of plaintext HTTP requests
- **`capture.py`** — two ways to get packets in: `replay_pcap()` (no privileges needed, works anywhere) or `live_capture()` (needs root — that's an OS requirement for raw sockets, not something this code can work around)
- **`analysis.py`** — simple combinable filters (protocol/host/port) and aggregate stats (protocol breakdown, top talkers, top ports, DNS queries, HTTP hosts)

I built a synthetic pcap generator (`generate_demo_pcap.py`) that constructs packets directly with Scapy — background TCP traffic, a DNS query, a plaintext HTTP request with a Host header, an ICMP ping, and a UDP burst to one port — so the whole thing is testable and demoable without needing root or a real network capture.

## Install & run

```bash
pip install -r requirements.txt
pip install -e .

# generate the demo pcap
python3 generate_demo_pcap.py

# analyze it
sniffer replay sample_data/demo_traffic.pcap --list

# filter down to just one host's UDP traffic
sniffer replay sample_data/demo_traffic.pcap --proto UDP --host 10.0.0.9

# live capture (needs sudo)
sudo sniffer live eth0
sudo sniffer live eth0 --count 100
```

### Example output

```
loaded 16 packet(s) from sample_data/demo_traffic.pcap
TCP   10.0.0.5:40000         -> 10.0.0.1:443           len=40
...
UDP   10.0.0.5:51000         -> 8.8.8.8:53             len=57  DNS query: example.com
TCP   10.0.0.5:52000         -> 93.184.216.34:80       len=112  HTTP Host: insecure-demo-site.test

16 packets, 657 bytes total

Protocol breakdown:
  TCP    9
  UDP    6
  ICMP   1

Top talkers (by packet count):
  10.0.0.1           14
  10.0.0.5           6
  ...

Plaintext HTTP hosts seen (worth flagging — no encryption):
  insecure-demo-site.test
```

## Tests

```bash
python3 tests/test_sniffer.py
```

11 tests against the real synthetic pcap (not hand-written fake data structures) — protocol breakdown counts, DNS/HTTP extraction, all three filter types individually and combined, top-talker ranking, and a check that an empty filter result doesn't crash the stats computation.

## Limitations

- Plaintext HTTP `Host` header extraction only works for cleartext HTTP — HTTPS traffic is encrypted, so this can't (and shouldn't be expected to) see inside it. That's not a bug; it's an inherent property of passive packet capture against encrypted traffic.
- No TCP stream reassembly — each packet is inspected independently, so an HTTP request split across multiple TCP segments wouldn't be fully captured. A production tool would reassemble the stream first.
- Filtering supports protocol/host/port only — not full BPF syntax.

---

## Explaining this project in an interview

**"Walk me through it."**
It's a packet sniffer with two capture modes — live (via Scapy, needs root like any raw-socket tool) or pcap replay — that parses each packet into a structured record, extracts protocol-specific detail like DNS queries and HTTP Host headers, and produces traffic statistics: top talkers, top ports, protocol breakdown.

**"Why can't it read HTTPS traffic?"**
Because it's encrypted — passive packet capture only sees ciphertext for HTTPS. Seeing inside encrypted traffic would need something else entirely, like a TLS-terminating proxy in the middle. That's actually the reason I specifically flag *plaintext* HTTP hosts in the output — it's a visible reminder of what's exposed vs. protected.

**"How did you test something that normally needs root/a real network?"**
I split packet capture from packet parsing specifically so I could build a synthetic pcap with Scapy — constructing packets directly rather than capturing real traffic — covering every protocol path the parser handles. The test suite runs against that pcap, so it's fully reproducible and needs no special privileges.

**"What's a limitation you'd want to fix first?"**
TCP stream reassembly. Right now each packet is analyzed independently, so anything split across multiple TCP segments (a large HTTP request, for instance) wouldn't be fully visible. A real implementation would buffer and reassemble streams before running protocol-level analysis on them.

## License

MIT
