# PcapView

A Wireshark-style packet analyzer for macOS. PySide6 GUI, scapy dissection.
Reads `.pcap`/`.pcapng` files and captures live from a network interface.

![three-pane layout](https://img.shields.io/badge/UI-three--pane-blue)

## Features

- Classic three-pane layout: packet list (No. / Time / Source / Destination /
  Protocol / Length / Info), layered detail tree, hex + ASCII dump
- **Customizable columns**: right-click the packet-list header (or use
  View ▸ Columns) to show, hide and reorder columns, drag them to rearrange,
  and drag their edges to resize. Src Port, Dst Port and TLS SNI are available
  beyond the seven defaults. Your layout is remembered between sessions
- **Rows coloured by protocol**, Wireshark-style — HTTP green, DNS blue, TLS
  teal, TCP lavender, UDP cyan, ARP yellow, and resets or undissectable packets
  red. The rules are an ordered, first-match-wins table in
  `pcapview/colorrules.py`
- **Light / dark / system appearance** (View ▸ Appearance), applied across all
  three panes, the follow-stream dialog and the filter bar, and remembered
  between sessions. "System" follows the macOS appearance, live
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

**PcapView opens no network connections.** It reads capture files and a BPF
device, and nothing else — a smoke test walks `pcapview/` with `ast` and fails
the build if any module gains a networking import, with no exempt module.
Passive reconnaissance used to live here as a second window; it is now its own
tool, [ReconView](https://github.com/Nostalgia2403/reconview).

## Setup & run

```sh
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python main.py samples/sample.pcap
```

Or open any capture via **File ▸ Open…** (⌘O).

## Build the .app

Packages PcapView into a double-clickable `PcapView.app` you can drop in
`/Applications`. Packaging is additive — `main.py` keeps working unchanged.

```sh
.venv/bin/python -m pip install -r requirements-dev.txt   # PyInstaller
.venv/bin/python scripts/build_app.py                     # -> dist/PcapView.app
cp -R dist/PcapView.app /Applications/
```

The build script cleans `build/` and `dist/`, runs `PcapView.spec`, and then
verifies the result: no unresolved imports, the cocoa platform plugin and
bundled resources present, no dangling symlinks, a valid ad-hoc signature, and
the scripted GUI self-test run twice — once normally, once under `env -i` with
`cwd=/` to reproduce what Finder gives a bundled app. It prints the app path,
size (~93 MB, arm64) and architecture.

**Gatekeeper.** The app is unsigned beyond an ad-hoc signature and is not
notarized. A locally built bundle carries no quarantine attribute, so it just
launches. If you ever move it through a browser, AirDrop or a zip, macOS will
refuse it as coming from an "unidentified developer" — right-click ▸ **Open**
once to bypass, or `xattr -dr com.apple.quarantine /Applications/PcapView.app`.

**Rebuilding the icon** (only if the mark changes — the `.icns` is committed):

```sh
.venv/bin/python scripts/make_icon.py
```

### Verifying the built app by hand

The automated checks drive live capture through a fake BPF socket, so they
never touch a real capture device. Confirm these by hand after a build:

- Double-click `PcapView.app` in `/Applications` — a window opens, the Dock
  shows the PcapView icon, and the menu bar reads "PcapView", not "Python".
- ⌘O a capture: `tls` filters to 7 rows in the sample, packet 22 reads
  `Client Hello (SNI=example.com)`, and the detail tree shows `server_name`.
  Packets 23–24 still show `[TLS segment of a reassembled PDU]` and
  `Continuation Data` — the documented no-reassembly limit, unchanged.
- Press **Start** on a live capture: either packets flow, or the ChmodBPF
  permission dialog appears and its **Open setup guide** button opens
  [docs/capture-setup.md](docs/capture-setup.md).

### What the bundle does and does not include

- Bundled: the sample capture, the capture-setup guide, and `tests/fakes.py`
  (so `--self-test` runs inside the bundle).
- No CA trust store, because nothing here makes an HTTPS request.
- Not declared: `CFBundleDocumentTypes`. Without a `QFileOpenEvent` handler,
  double-clicking a `.pcap` would open an empty window and could steal the
  default handler from Wireshark. The handler comes first, then the file type.
- arm64 only. Building for Intel means dropping `target_arch` in the spec.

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

The self-test covers dissection (including TLS/SNI), the display filters, all
three panes, follow-stream, and the live-capture pipeline via a fake BPF
socket. `scripts/build_app.py` runs the same check against the built `.app`, so
one exit code says whether the bundle dissects correctly — see
[Build the .app](#build-the-app).

## Known limitations

- No TLS decryption (HTTP dissection is plaintext, port-80 style)
- Stream reassembly uses capture order with retransmission dedup; no true
  out-of-order resequencing
- No pcapng-specific metadata (interface/comment blocks) shown
- Live capture holds all packets in memory; there is no ring buffer or
  auto-save for long-running captures
