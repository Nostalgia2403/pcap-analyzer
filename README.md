# PcapView

A Wireshark-style packet analyzer for macOS. PySide6 GUI, scapy dissection.
Reads `.pcap`/`.pcapng` files and captures live from a network interface.

![three-pane layout](https://img.shields.io/badge/UI-three--pane-blue)

## Features

- Classic three-pane layout: packet list (No. / Time / Source / Destination /
  Protocol / Length / Info), layered detail tree, hex + ASCII dump
- Dissects Ethernet, IPv4, IPv6, TCP, UDP, DNS, and plaintext HTTP
- TLS: reads the cleartext parts of a handshake — the server name (SNI) an
  HTTPS connection asks for lands right in the Info column, alongside the
  negotiated version, handshake messages and cipher list. Encrypted records are
  labeled as application data; **nothing is decrypted**
- **Live capture** from a selected interface, with a BPF capture filter,
  start/stop control and a live packet counter — packets stream into the same
  panes as they arrive. Requires a one-time permission setup:
  see [docs/capture-setup.md](docs/capture-setup.md)
- Save a live capture to a `.pcap` file (File ▸ Save Capture As…)
- Display filter bar with live validation (green = valid, red = invalid),
  working identically on loaded files and live captures
- Follow TCP Stream: right-click a TCP packet → reconstructed conversation,
  client in red / server in blue, retransmissions deduplicated

## Setup & run

```sh
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python main.py samples/sample.pcap
```

Or open any capture via **File ▸ Open…** (⌘O).

## Two filters, two languages

PcapView has two filter fields and they are **not** the same language:

| | Capture filter (top bar) | Display filter (second bar) |
|---|---|---|
| Syntax | BPF / libpcap | PcapView's own (below) |
| Applied | by the kernel, while capturing | after dissection, to what's loaded |
| Effect | non-matching packets are never captured | non-matching packets are hidden, not lost |
| Example | `tcp port 443` | `tcp.port == 443` |

The capture filter only applies to live capture; the display filter works on
both live captures and loaded files.

## Display filter syntax

A small Wireshark-flavored subset:

| Kind | Examples |
|---|---|
| Protocol atoms | `eth`, `ip`, `ipv6`, `tcp`, `udp`, `icmp`, `arp`, `dns`, `http`, `tls` |
| Address fields (`==`, `!=`) | `ip.addr`, `ip.src`, `ip.dst`, `ipv6.addr`, `ipv6.src`, `ipv6.dst` |
| Numeric fields (`==`, `!=`, `>`, `<`, `>=`, `<=`) | `tcp.port`, `tcp.srcport`, `tcp.dstport`, `udp.port`, `udp.srcport`, `udp.dstport`, `tls.handshake.type`, `frame.len` |
| Text fields (`==`, `!=`) | `tls.sni` |
| Boolean | `&&`/`and`, `\|\|`/`or`, `!`/`not`, parentheses |

Examples: `tcp.port == 443`, `ip.addr == 10.0.0.1 && !dns`, `(dns || http) and frame.len > 100`, `tls.sni == example.com`

Semantics notes:

- Multi-valued fields (`ip.addr`, `tcp.port`) match `==` if **any** value matches.
- `!=` means "**no** value equals" — more intuitive than Wireshark's any-mismatch rule.
- Comparisons on packets lacking the field are false.
- Text fields compare case-insensitively (hostnames are).

## Testing

```sh
.venv/bin/python tests/test_smoke.py                    # headless core tests
.venv/bin/python main.py --self-test samples/sample.pcap  # scripted GUI check
```

`samples/sample.pcap` is generated — never edit it in place; modify
`scripts/make_sample_pcap.py` and rerun it.

## Known limitations

- No TLS decryption (HTTP dissection is plaintext, port-80 style)
- Stream reassembly uses capture order with retransmission dedup; no true
  out-of-order resequencing
- No pcapng-specific metadata (interface/comment blocks) shown
- Live capture holds all packets in memory; there is no ring buffer or
  auto-save for long-running captures
