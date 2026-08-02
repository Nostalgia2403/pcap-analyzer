# PcapView

Wireshark-style pcap viewer for macOS: PySide6 GUI over scapy dissection.

## Scope

- Reads `.pcap`/`.pcapng` files **and** captures live from an interface
  (`pcapview/capture.py`), with save-to-pcap.
- Dissected protocols: Ethernet, IPv4, IPv6, TCP, UDP, DNS, HTTP (plaintext),
  TLS (cleartext record/handshake only — SNI, versions, handshake types; there
  is deliberately **no** decryption, and records split across TCP segments are
  labeled rather than reassembled). TLS is recognized on TCP/443 only, which is
  where scapy binds the record layer.
  To add a protocol, use the `/add-protocol` skill.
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

## Architecture rules

- `pcapview/dissector.py`, `pcapview/filters.py`, `pcapview/stream.py` and
  `pcapview/capture.py` are the Qt-free core — never import PySide6 there;
  headless tests depend on it.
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
  `dissector.dissect_packet()` so the columns are identical.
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
