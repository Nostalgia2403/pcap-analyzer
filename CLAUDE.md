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
- **PcapView opens no network connections at all.** It reads capture files
  and a BPF device; that is the whole of its I/O. This is an invariant with no
  exceptions, enforced by an `ast` scan over `pcapview/` (see Architecture
  rules) — not an aspiration.
- Not in scope, deliberately:
  - **Passive reconnaissance.** It lived here as a second window and now has
    its own repo, `~/reconview` (ReconView). Anything that needs to ask a
    third party about a host belongs there, behind its allow-list; it does not
    come back, not even "just one lookup".
  - A Burp-style intercepting proxy. Don't pull it in.
  - Anything else requiring egress. If a feature needs the network, that is
    the signal it is not a PcapView feature.

## Stack & running it

- Python 3.12 virtualenv at `.venv/`, on the **python.org framework build**
  (`/Library/Frameworks/Python.framework/Versions/3.12`), whose
  `Install Certificates.command` has never been run here — so OpenSSL's
  compiled-in `cert.pem` path does not exist and `ssl.create_default_context()`
  loads **zero** CAs. Nothing here makes an HTTPS request, so this costs
  PcapView nothing; it is recorded because it is a property of the environment
  that has bitten a sibling project, not of this code.
- Dependencies: PySide6, scapy (`requirements.txt`). That is the whole list and
  it should stay short.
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
  is Qt-free and works frozen or from a checkout. Never hardcode a
  repo-relative path in `pcapview/` — it will not exist for a `.app` user.
  Adding a bundled file means editing **three** places: `datas` in the spec,
  `must_exist` in `build_app.py`, and the "Bundled:" list in the README.
- **No CA trust store is bundled**, because nothing here makes an HTTPS
  request. If that ever stops being true, read the packaging notes in
  `~/reconview` first — a frozen app has no OpenSSL installation behind it, and
  the failure mode is remote-only and looks like a service outage.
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
  `pcapview/capture.py`, `pcapview/resources.py`, `pcapview/columns.py`,
  `pcapview/colorrules.py` and `pcapview/prefs.py` are the Qt-free core —
  never import PySide6 there; headless tests depend on it. (`prefs.QtPrefs`
  imports `QSettings` inside the constructor for exactly this reason.) A
  subprocess check in `tests/test_smoke.py` asserts the whole list stays
  importable without PySide6.
- The filter grammar is documented in the `wireshark-filter-syntax` skill; keep
  that skill in sync with `filters.py` changes.
- **UI presentation is data, not code branches.** A column is a `ColumnSpec` in
  `columns.py` (key, title, width, alignment, extractor); a row colour is an
  ordered, first-match-wins `ColorRule` in `colorrules.py` carrying **both** a
  light and a dark `(bg, fg)` pair. `packet_model.py` holds no column indices
  and no protocol names. Adding either is one entry plus a smoke-test
  assertion — see the `add-protocol-dissector` skill.
  - Foreground and background are set together or not at all. An unmatched row
    returns `None` for both and inherits the palette, which is what keeps it
    readable in either theme; pinning a foreground alone is what broke dark
    mode before.
  - `colorrules.is_bad()` is a **heuristic** over the Info string, because
    `PacketRecord` has no malformed flag and no TCP flags field. It catches
    dissection failures and resets, not retransmits or bad checksums. Fixing
    it properly means changing the dissector, so it is not a casual edit.
- **User preferences** live in `pcapview/prefs.py` behind a `Prefs` protocol,
  persisted with `QSettings` (`ui/columns`, `ui/theme`). Decoding is total: a
  corrupt or future-version value degrades to defaults rather than preventing
  launch. `MainWindow(prefs=...)` takes an injected store, and `--self-test`
  passes `MemoryPrefs()` so the scripted check neither reads nor overwrites the
  real preferences — mirror that injection for anything else that persists.
- **Theme**: `theme.py` keeps the native macOS style for `system` and switches
  to Fusion for forced `light`/`dark`, because the native style ignores an
  application palette on several controls. Widgets that paint their own colours
  instead of inheriting the palette (the packet list, the filter bar's validity
  tint, the follow-stream HTML) must each be updated in
  `MainWindow._sync_theme_dependents` or the equivalent — everything else
  inherits and needs nothing.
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
- **Zero egress, enforced**: no module under `pcapview/` may import anything
  that can open a socket. The banned list is wider than the obvious four —
  `QtNetwork`, `asyncio`, `subprocess` and `webbrowser` are all in it. A
  smoke-test `ast` scan walks `pcapview/` recursively and catches
  function-body and `importlib`/`__import__` forms that a grep would miss;
  a `PreToolUse` hook (`guard_no_egress.py`) blocks it earlier still. **There
  is no exempt module**, and adding one is not a fix — it is the signal that
  the feature belongs in `~/reconview` instead. (Recon used to be that
  exemption, which is exactly why it left.)

## Hard rules

- **Never edit `samples/sample.pcap` in place.** It is generated; change
  `scripts/make_sample_pcap.py` and regenerate instead. (A hook enforces this.)
- **Never commit `.venv/`** or edit anything under it. (Hook-enforced too.)
- **Never run privilege-changing system commands** (`sudo`, `dseditgroup`,
  `chmod`/`chgrp` on `/dev/bpf*`, `launchctl load`) and never run the app with
  `sudo`. BPF capture access is a one-time setup the *user* performs — document
  it in `docs/capture-setup.md` and point them there. The app must detect
  missing capture permission and explain it, never crash or auto-fix.
- **Never add a network call, anywhere.** Not a "quick check", not a version
  ping, not an update check, not a docs fetch. PcapView is a passive local
  viewer and its value depends on that being true without qualification. The
  `ast` scan and the hook enforce it; if you find yourself wanting to weaken
  either, the feature belongs in `~/reconview`.
- **The test suite never touches the network** — trivially, since nothing in
  the app can. Keep it that way: a test that reaches out is as much a bug as a
  module that does.
- **Always run `tests/test_smoke.py`** — and the `--self-test` GUI check for UI
  changes — before considering any dissection/filter change done. Use the
  `test-runner` subagent for this and the `dissector-reviewer` subagent to
  review dissector/filter changes, before calling them complete.
