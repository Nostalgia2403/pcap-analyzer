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
- **Recon scope** (`pcapview/recon*.py`): passive reconnaissance against
  targets the user explicitly authorized in `recon_targets.toml`. In scope —
  DNS records, reverse DNS, RDAP (falling back to port-43 WHOIS only where a
  TLD has no RDAP), certificate-transparency history via crt.sh, and
  ASN/prefix/country via Team Cymru. Every provider queries a **third-party
  data source; none connects to the target itself.** Use the
  `recon-conventions` skill before touching it. Deliberate limits, not gaps:
  - *No active techniques.* No port scanning, service probing, banner grabbing
    or brute-forcing, and no requests to the target.
  - *No CDN-origin-bypass features.* CT results list every name in the log
    because that is what the log contains; nothing here exists to defeat origin
    protection, and the allow-list bounds every lookup regardless.
  - *No credentials, so no passive-DNS history* (every source needs a key) and
    *no city-level GeoIP*. CT issuance dates are the historical view that ships.
  - *Derivation is one hop and user-triggered.* A discovered IP or CT name is
    inert until the user explicitly asks for it; nothing fans out on its own.
- Not in scope (deliberately, for later phases): a Burp-style intercepting
  proxy. Don't pull it in.

## Stack & running it

- Python 3.12 virtualenv at `.venv/`, on the **python.org framework build**
  (`/Library/Frameworks/Python.framework/Versions/3.12`), whose
  `Install Certificates.command` has never been run here — so OpenSSL's
  compiled-in `cert.pem` path does not exist and `ssl.create_default_context()`
  loads **zero** CAs. Do not assume a working system trust store.
- Dependencies: PySide6, scapy, certifi (`requirements.txt`). Recon's *logic*
  adds no runtime dependency — DNS-over-HTTPS, RDAP, crt.sh and WHOIS all run
  on stdlib `urllib`/`socket`, and the allow-list parses with stdlib
  `tomllib`. Keep it that way; a lookup library with plugin-style imports is
  the same packaging hazard class as scapy's lazy layer loading (see below).
  **certifi is the one deliberate exception**, and it is data, not logic: a
  `.pem` plus a `where()`, with no import machinery to go wrong. It is not
  optional — see the trust-store note under Packaging.
- Run the app: `.venv/bin/python main.py [samples/sample.pcap]`
- Live recon check (**makes one real request**, so not part of any test run):
  `.venv/bin/python main.py --recon-live-check` — queries the first
  allow-listed target over DNS-over-HTTPS and exits 0/1. Takes no target
  argument by design: it uses the allow-list, so it adds no way to name a
  target, the same reason the recon window has a combo box and not a field.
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
  `docs/capture-setup.md`, `docs/recon-authorization.md`,
  `samples/recon_targets.example.toml`) is resolved through
  `pcapview/resources.py`, which is Qt-free and works frozen or from a
  checkout. Never hardcode a repo-relative path in `pcapview/` — it will not
  exist for a `.app` user. Adding a bundled file means editing **three**
  places: `datas` in the spec, `must_exist` in `build_app.py`, and the
  "Bundled:" list in the README. A real recon allow-list is **never** bundled —
  the example uses RFC 5737/2606 documentation space only.
- **The CA trust store must be bundled.** A frozen app has no OpenSSL
  installation behind it, so `ssl`'s defaults resolve to nothing and every
  recon HTTPS provider fails `CERTIFICATE_VERIFY_FAILED` on the user's machine
  while port-43 WHOIS — the one provider with no TLS — keeps working. That
  split is the signature of this bug; it looks like a provider outage.
  `recon_net.ca_bundle_path()` resolves certifi's `cacert.pem`, the spec
  collects it, and `_https_get` refuses to run at all rather than silently
  downgrade verification. Verify a build with
  `PcapView.app/Contents/MacOS/PcapView --recon-live-check`, which makes one
  real lookup against an allow-listed target and exits 0/1 — the trust store
  is the one thing no offline test can prove.
- **Provider `Accept` headers are load-bearing.** `cloudflare-dns.com/dns-query`
  serves RFC 8484 wire format by default and answers HTTP 400 to
  `application/json`; only `application/dns-json` selects the JSON API. A fake
  that matches on host alone cannot see a wrong header, so the smoke tests
  assert the header, and `--recon-live-check` catches what they cannot.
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
  `pcapview/capture.py`, `pcapview/resources.py`, `pcapview/recon_targets.py`,
  `pcapview/recon_net.py` and `pcapview/recon.py` are the Qt-free core —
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
- **Recon egress choke point**: `pcapview/recon_net.py` is the *only* module in
  the repo that may import `urllib`, `socket`, `ssl`, `http.client` or
  `requests`, and every one of its entry points takes an `AllowedTarget` rather
  than a `str`. That is what makes the allow-list a boundary the type system
  enforces instead of a convention each call site must remember. The token is
  not a shared sentinel but an HMAC bound to its own fields, so `replace()`,
  `copy` and pickle cannot move it to another host, and every egress point
  re-checks it with `verify()` — `frozen=True` does not stop
  `object.__setattr__`, so a construction-time check alone would miss a swap.
  A smoke-test `ast` scan walks `pcapview/` recursively and fails the build if
  any other module gains a socket-opening import (the list is wider than the
  obvious four — `QtNetwork`, `asyncio`, `subprocess` and `webbrowser` are all
  in it); a `PreToolUse` hook (`guard_recon.py`) blocks it earlier still.
- **Recon threading contract**: mirrors capture's. Worker threads only append
  `ReconEvent` to the `ReconSession` deque, never touching Qt; the GUI drains
  on a `QTimer` (`ReconWindow._drain_session`). `submit()` authorizes
  synchronously in the caller's thread so an unauthorized target raises
  `TargetNotAllowed` before any thread exists. `stop()` sets a cancel flag and
  never joins on the GUI thread — workers are daemons bounded by the per-request
  timeout, and results arriving after cancellation are discarded.
- Recon is a **separate top-level window** (`ReconWindow`), not a tab in the
  three-pane layout: it has no packets, no selection and no hex, and a tool that
  makes outbound requests should not look like the passive local viewer. It is
  reached from `Tools ▸ Recon…` or from a packet's context menu, where the entry
  is greyed out unless that address is already allow-listed.

## Hard rules

- **Never edit `samples/sample.pcap` in place.** It is generated; change
  `scripts/make_sample_pcap.py` and regenerate instead. (A hook enforces this.)
- **Never commit `.venv/`** or edit anything under it. (Hook-enforced too.)
- **Never run privilege-changing system commands** (`sudo`, `dseditgroup`,
  `chmod`/`chgrp` on `/dev/bpf*`, `launchctl load`) and never run the app with
  `sudo`. BPF capture access is a one-time setup the *user* performs — document
  it in `docs/capture-setup.md` and point them there. The app must detect
  missing capture permission and explain it, never crash or auto-fix.
- **Recon runs only against `recon_targets.toml`.** Never look up a target that
  is not in the user's allow-list, never add a UI path that accepts a typed
  target, and never bypass `AllowList.authorize()` for a "quick check" — it
  raises `TargetNotAllowed` rather than returning a falsy value precisely so a
  skipped check cannot become a silent lookup. Never construct an
  `AllowedTarget` directly; never add a network call outside
  `pcapview/recon_net.py`. A missing config file means **zero** authorized
  targets, never "allow all". Read the `recon-conventions` skill before
  changing any of this, and never perform recon from the shell (`curl`, `dig`,
  `whois`) to work around the module — a hook blocks it, and the module exists
  because the shell cannot tell an authorized target from an unauthorized one.
- **Never let the test suite touch the network.** Recon tests inject fakes at
  the transport seam (`opener=` / `connect=`) so the real request logic still
  runs, and redirect `PCAPVIEW_RECON_TARGETS` and `PCAPVIEW_RECON_AUDIT_LOG`
  into a temp dir so they never write to the developer's `~/.config`.
- **Always run `tests/test_smoke.py`** — and the `--self-test` GUI check for UI
  changes — before considering any dissection/filter change done. Use the
  `test-runner` subagent for this, the `dissector-reviewer` subagent to
  review dissector/filter changes, and the `recon-reviewer` subagent (not
  `dissector-reviewer`) for anything under `pcapview/recon*.py`, before calling
  them complete.
