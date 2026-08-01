# PcapView

A first-draft, Wireshark-style packet analyzer for macOS. PySide6 GUI, scapy
dissection. Offline analysis of `.pcap`/`.pcapng` files only — no live capture yet.

![three-pane layout](https://img.shields.io/badge/UI-three--pane-blue)

## Features

- Classic three-pane layout: packet list (No. / Time / Source / Destination /
  Protocol / Length / Info), layered detail tree, hex + ASCII dump
- Dissects Ethernet, IPv4, IPv6, TCP, UDP, DNS, and plaintext HTTP
- Display filter bar with live validation (green = valid, red = invalid)
- Follow TCP Stream: right-click a TCP packet → reconstructed conversation,
  client in red / server in blue, retransmissions deduplicated

## Setup & run

```sh
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python main.py samples/sample.pcap
```

Or open any capture via **File ▸ Open…** (⌘O).

## Filter syntax

A small Wireshark-flavored subset:

| Kind | Examples |
|---|---|
| Protocol atoms | `eth`, `ip`, `ipv6`, `tcp`, `udp`, `icmp`, `arp`, `dns`, `http` |
| Address fields (`==`, `!=`) | `ip.addr`, `ip.src`, `ip.dst`, `ipv6.addr`, `ipv6.src`, `ipv6.dst` |
| Numeric fields (`==`, `!=`, `>`, `<`, `>=`, `<=`) | `tcp.port`, `tcp.srcport`, `tcp.dstport`, `udp.port`, `udp.srcport`, `udp.dstport`, `frame.len` |
| Boolean | `&&`/`and`, `\|\|`/`or`, `!`/`not`, parentheses |

Examples: `tcp.port == 443`, `ip.addr == 10.0.0.1 && !dns`, `(dns || http) and frame.len > 100`

Semantics notes:

- Multi-valued fields (`ip.addr`, `tcp.port`) match `==` if **any** value matches.
- `!=` means "**no** value equals" — more intuitive than Wireshark's any-mismatch rule.
- Comparisons on packets lacking the field are false.

## Testing

```sh
.venv/bin/python tests/test_smoke.py                    # headless core tests
.venv/bin/python main.py --self-test samples/sample.pcap  # scripted GUI check
```

`samples/sample.pcap` is generated — never edit it in place; modify
`scripts/make_sample_pcap.py` and rerun it.

## Known limitations (first draft)

- No live capture, no TLS decryption (HTTP dissection is plaintext, port-80 style)
- Stream reassembly uses capture order with retransmission dedup; no true
  out-of-order resequencing
- No pcapng-specific metadata (interface/comment blocks) shown
