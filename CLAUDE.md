# PcapView

Wireshark-style pcap viewer for macOS: PySide6 GUI over scapy dissection.

## Scope

- Reads `.pcap`/`.pcapng` files **and** captures live from an interface
  (`pcapview/capture.py`), with save-to-pcap.
- Dissected protocols: Ethernet, IPv4, IPv6, TCP, UDP, DNS, HTTP (plaintext),
  TLS. To add a protocol, use the `/add-protocol` skill.
- **TLS scope** (`pcapview/dissector.py`): the cleartext record layer and
  handshake only — SNI, versions, handshake types, cipher lists. There is
  deliberately **no** decryption and no key-log support; encrypted records are
  labeled, never read. Two limits are by design, not bugs to fix casually:
  - *Port 443 only.* That is where scapy binds the record layer, so a real
    ClientHello on 8443 shows as plain TCP. The converse also holds: anything
    else on 443 matches the `tls` filter atom and is shown as
    `Continuation Data`, since a mid-record fragment and an unrelated payload
    are indistinguishable without stream state.
  - *No reassembly.* A handshake record spanning TCP segments (a large
    Certificate, typically) degrades to a labeled fragment —
    `[TLS segment of a reassembled PDU]` when a record header is present but
    its body runs past the end, `Continuation Data` when there is no header.
    It is never mis-parsed. Full dissection would require cross-packet state,
    which the per-packet contract below rules out.
- Not in scope (deliberately, for later phases): IP recon features, and a
  Burp-style intercepting proxy. Don't pull them in.

## Stack & running it

- Python 3.12 virtualenv at `.venv/` (created with Homebrew `python3.12`).
  Dependencies: PySide6, scapy (`requirements.txt`).
- Run the app: `.venv/bin/python main.py [samples/sample.pcap]`
- Scripted GUI check: `.venv/bin/python main.py --self-test samples/sample.pcap`
  (exits 0 on pass).
- Headless tests: `.venv/bin/python tests/test_smoke.py`
- Regenerate the sample capture: `.venv/bin/python scripts/make_sample_pcap.py`
- Build the .app: `.venv/bin/python scripts/build_app.py` (needs
  `requirements-dev.txt`). Regenerate the icon: `scripts/make_icon.py`.

## Packaging (PcapView.app)

- PyInstaller onedir bundle, arm64-thin, ad-hoc signed, driven by
  `PcapView.spec` + `scripts/build_app.py`. Packaging is **additive** — never
  refactor the entry point in a way that breaks `python main.py` or
  `--self-test`.
- **Bundled data** (`tests/fakes.py`, `samples/sample.pcap`,
  `docs/capture-setup.md`) is resolved through `pcapview/resources.py`, which
  is Qt-free and works frozen or from a checkout. Never hardcode a repo-relative
  path in `pcapview/` — it will not exist for a `.app` user.
- **scapy needs `collect_submodules`.** `scapy/layers/all.py` `importlib`s ~52
  layers and `scapy/data.py` imports `scapy.libs.{manuf,ethertypes,
  bluetoothids}` from inside function bodies. Static analysis sees none of it.
- **Pruning a Qt framework means pruning its top-level symlink too.**
  PyInstaller collects a `SYMLINK` TOC entry (dest `QtSvg`) alongside
  `PySide6/Qt/lib/QtSvg.framework`; drop one without the other and the bundle
  gets a dangling symlink, which makes `codesign --verify` fail for the whole
  app with a misleading "No such file or directory". Prune in the spec, before
  `COLLECT` — editing the built `.app` invalidates the signature and arm64 then
  SIGKILLs it.
- **No `CFBundleDocumentTypes`** until a `QFileOpenEvent` handler exists;
  declaring the type first makes double-clicking a `.pcap` open an empty window
  and can steal the default handler from Wireshark.
- The bundle changes nothing about capture permissions — `/dev/bpf*` is plain
  POSIX, identical under Finder and the shell. Still ChmodBPF, still user-run.

## Architecture rules

- `pcapview/dissector.py`, `pcapview/filters.py`, `pcapview/stream.py`,
  `pcapview/capture.py` and `pcapview/resources.py` are the Qt-free core —
  never import PySide6 there; headless tests depend on it.
- The filter grammar is documented in the `wireshark-filter-syntax` skill; keep
  that skill in sync with `filters.py` changes.
- **Capture threading contract**: the sniffer thread only appends to the
  `CaptureSession` deque — it never touches Qt widgets. The GUI drains that
  deque on a `QTimer` in the GUI thread (`MainWindow._drain_capture`).
  Startup errors are raised synchronously by `CaptureSession.start()` (the
  socket is opened in the caller's thread); failures *after* startup are
  detected by polling `died_unexpectedly()` on each drain tick, because scapy
  swallows some socket errors and leaves `AsyncSniffer.exception` empty.
- Both file loading and live capture must dissect through
  `dissector.dissect_packet()` so the columns are identical. Dissection is
  strictly **per-packet**: no cross-packet state, which is why TLS records
  spanning segments are labeled rather than reassembled.
- **Trust the IP header for payload length, not the layer chain.** Ethernet
  pads frames to a 60-byte minimum and scapy hands that padding back looking
  exactly like payload, so `_tcp_payload_len()` bounds anything read off the
  end of a segment. Skipping it makes every bare ACK/SYN/FIN in a real capture
  dissect as TLS. The sample generator pads its payload-less frames so the
  tests actually cover this.
- Saving snapshots the packet list first (`PacketTableModel.snapshot_packets`)
  so a concurrent drain can't mutate it mid-write.

## Hard rules

- **Never edit `samples/sample.pcap` in place.** It is generated; change
  `scripts/make_sample_pcap.py` and regenerate instead. (A hook enforces this.)
- **Never commit `.venv/`** or edit anything under it. (Hook-enforced too.)
- **Never run privilege-changing system commands** (`sudo`, `dseditgroup`,
  `chmod`/`chgrp` on `/dev/bpf*`, `launchctl load`) and never run the app with
  `sudo`. BPF capture access is a one-time setup the *user* performs — document
  it in `docs/capture-setup.md` and point them there. The app must detect
  missing capture permission and explain it, never crash or auto-fix.
- **Always run `tests/test_smoke.py`** — and the `--self-test` GUI check for UI
  changes — before considering any dissection/filter change done. Use the
  `test-runner` subagent for this, and the `dissector-reviewer` subagent to
  review dissector/filter changes before calling them complete.
