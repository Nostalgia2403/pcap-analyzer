---
name: add-protocol
description: Repeatable checklist for adding a new protocol dissector to PcapView (dissection case, filter fields, sample packets, smoke-test assertions). Use whenever adding support for a protocol such as ICMP details, ARP, TLS, DHCP, etc.
---

# Adding a protocol dissector to PcapView

Work through every step; the change is not done until step 6 passes.

## 1. Dissection (`pcapview/dissector.py`)

- Import the scapy layer (prefer scapy's built-in dissectors; if scapy needs a
  `load_layer(...)` or bind, do it at module import like the HTTP import).
- Add the protocol to `top_protocol()` — **order matters**: most-specific /
  highest-layer protocols must be checked before their transports (e.g. DNS
  before UDP).
- Add an `_info()` branch producing a Wireshark-style summary string (mimic
  the real Wireshark Info column wording). Wrap risky field access — the
  `_info` try/except must keep malformed packets from breaking the list.
- The detail pane (`build_layer_tree`) walks `fields_desc` generically and
  usually needs no change; only special-case it if the generic field repr is
  unreadable.

## 2. Row color (`pcapview/colorrules.py`)

Append a `ColorRule` to `RULES`. It needs **both** a light and a dark
`(background, foreground)` pair — never a background alone, or the row goes
unreadable in one theme. `packet_model.py` builds the brushes; nothing there
needs editing.

`RULES` is ordered and first match wins, so position matters: put the new rule
above any protocol it rides on (HTTP sits above TCP for exactly this reason),
and below `Bad packet`. Add a `rule_index_for` assertion to the "coloring
rules" section of `tests/test_smoke.py`.

## 3. Filters (`pcapview/filters.py`)

- Add a layer-presence atom to `PROTOCOLS`.
- Add any useful fields to `FIELDS` as `(kind, accessor)` — `"num"` or
  `"addr"`; accessor returns a **list** of values (empty list when the layer
  is absent).
- Update the `wireshark-filter-syntax` skill and the README filter table.

## 4. Sample traffic (`scripts/make_sample_pcap.py`)

- Craft at least one representative packet (a request/response pair where the
  protocol has one) with realistic field values and a monotonically increasing
  `pkt.time`.
- Regenerate: `.venv/bin/python scripts/make_sample_pcap.py`.
  **Never hand-edit `samples/sample.pcap`** — a hook blocks it anyway.

## 5. Tests (`tests/test_smoke.py`)

- Update the expected total packet count.
- Assert: the new record's `protocol` name, a distinctive substring of its
  `info` line, and at least one filter expression using the new atom/fields.
- Existing hard-coded filter counts (e.g. `udp`, `frame.len`) may shift when
  packets are added — recompute them.

## 6. Verify

Run the `test-runner` subagent (headless tests + `--self-test` GUI check),
then have the `dissector-reviewer` subagent review the diff. Both must pass
before the change is complete.
