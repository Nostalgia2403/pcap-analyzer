---
name: wireshark-filter-syntax
description: Reference for PcapView's display-filter grammar — protocol atoms, field comparisons, boolean operators, and semantics. Use when writing, debugging, or extending filter expressions, or when modifying pcapview/filters.py.
---

# PcapView display-filter syntax

> **Not the same as the capture filter.** The capture-filter field in the
> toolbar takes **BPF/libpcap** syntax (`tcp port 443`) and is applied by the
> kernel while capturing. Everything below describes the **display** filter
> (`tcp.port == 443`), applied after dissection to packets already held.

Implemented in `pcapview/filters.py` (`compile_filter(text)` → predicate over
`PacketRecord`, raises `FilterError` on bad input, returns `None` for blank).
**Keep this document in sync with `FIELDS` and `PROTOCOLS` in that file.**

## Grammar

```
expr     := or_expr
or_expr  := and_expr (("||" | "or") and_expr)*
and_expr := not_expr (("&&" | "and") not_expr)*
not_expr := ("!" | "not") not_expr | primary
primary  := "(" expr ")" | FIELD OP VALUE | PROTOCOL
```

Keywords (`and`/`or`/`not`) are case-insensitive; `&&`, `||`, `!` are synonyms.

## Protocol atoms (layer-presence tests)

`eth`, `ip` (IPv4), `ipv6`, `tcp`, `udp`, `icmp`, `arp`, `dns`, `http`

`http` is true when scapy dissected an `HTTPRequest` or `HTTPResponse` layer
(plaintext HTTP, port-80 style binding).

## Fields

| Field | Kind | Operators |
|---|---|---|
| `ip.addr`, `ip.src`, `ip.dst` | address | `==` `!=` |
| `ipv6.addr`, `ipv6.src`, `ipv6.dst` | address | `==` `!=` |
| `tcp.port`, `tcp.srcport`, `tcp.dstport` | numeric | `==` `!=` `>` `<` `>=` `<=` |
| `udp.port`, `udp.srcport`, `udp.dstport` | numeric | `==` `!=` `>` `<` `>=` `<=` |
| `frame.len` | numeric | `==` `!=` `>` `<` `>=` `<=` |

Address values are normalized with Python's `ipaddress` module, so
`ipv6.addr == 2001:DB8::5` matches `2001:db8::5`. Numeric values accept
`0x`-prefixed hex (parsed with `int(v, 0)`).

## Semantics (deliberate differences from Wireshark)

- Multi-valued fields (`ip.addr` covers src+dst; `tcp.port` covers both ports):
  `==` matches if **any** value matches.
- `!=` means "**no** value equals the target" — NOT Wireshark's
  "any value differs" rule, which makes `ip.addr != x` nearly always true.
- Any comparison on a packet that lacks the layer evaluates to **false**
  (so `tcp.port == 80` is false for UDP packets, and `!tcp` is the way to
  exclude TCP).

## Examples

```
tcp.port == 443
ip.addr == 10.0.0.1 && !dns
(dns || http) and frame.len > 100
udp.port == 53 and ipv6
not (tcp && !http)
```
