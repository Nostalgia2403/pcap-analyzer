# PcapView

Wireshark-style pcap viewer for macOS: PySide6 GUI over scapy dissection.

## Scope

- **Offline pcap analysis only.** Reads `.pcap`/`.pcapng` files. There is **no live
  capture** in this project yet — do not add capture interfaces, BPF, or anything
  requiring elevated privileges unless the user explicitly asks.
- Dissected protocols: Ethernet, IPv4, IPv6, TCP, UDP, DNS, HTTP (plaintext).
  To add a protocol, use the `/add-protocol` skill.

## Stack & running it

- Python 3.12 virtualenv at `.venv/` (created with Homebrew `python3.12`).
  Dependencies: PySide6, scapy (`requirements.txt`).
- Run the app: `.venv/bin/python main.py [samples/sample.pcap]`
- Scripted GUI check: `.venv/bin/python main.py --self-test samples/sample.pcap`
  (exits 0 on pass).
- Headless tests: `.venv/bin/python tests/test_smoke.py`
- Regenerate the sample capture: `.venv/bin/python scripts/make_sample_pcap.py`

## Architecture rules

- `pcapview/dissector.py`, `pcapview/filters.py`, `pcapview/stream.py` are the
  Qt-free core — never import PySide6 there; headless tests depend on it.
- The filter grammar is documented in the `wireshark-filter-syntax` skill; keep
  that skill in sync with `filters.py` changes.

## Hard rules

- **Never edit `samples/sample.pcap` in place.** It is generated; change
  `scripts/make_sample_pcap.py` and regenerate instead. (A hook enforces this.)
- **Never commit `.venv/`** or edit anything under it. (Hook-enforced too.)
- **Always run `tests/test_smoke.py`** — and the `--self-test` GUI check for UI
  changes — before considering any dissection/filter change done. Use the
  `test-runner` subagent for this, and the `dissector-reviewer` subagent to
  review dissector/filter changes before calling them complete.
