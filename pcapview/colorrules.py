"""Packet-list colouring rules — an ordered, first-match-wins table.

Wireshark's model, and worth copying: a rule is a predicate plus a colour, and
the first one that matches wins. Order is therefore meaningful — the bad-packet
rule sits first so a TCP reset is red rather than TCP blue.

Qt-free on purpose. Colours are hex strings and rules are plain callables, so
the whole table is assertable from the headless tests; packet_model.py turns
the strings into brushes once at import.

Adding a protocol is one entry in RULES. Because `match` is any callable of a
PacketRecord, a user-defined rule can later be
`filters.compile_filter(expression)` — which already returns exactly that
signature — with no change to this module. That is the intended path to custom
rules, deliberately not built yet.

**The bad-packet rule is a heuristic**, and knowingly so. PacketRecord carries
no malformed flag and no TCP flags field, and adding either means changing the
dissector, which is out of scope for a UI change. So it reads the Info string
the dissector already produced. That catches dissection failures and resets; it
does *not* catch retransmissions, bad checksums, or window-full conditions the
way Wireshark does. If a real signal ever lands on PacketRecord, replace the
predicate here and nothing else moves.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .dissector import PacketRecord

#: Info text the live-capture path writes when scapy cannot dissect a packet.
DISSECTION_FAILED = "[dissection failed]"


@dataclass(frozen=True)
class ColorRule:
    name: str
    match: Callable[[PacketRecord], bool]
    light: tuple[str, str]   # (background, foreground)
    dark: tuple[str, str]

    def colors(self, dark: bool) -> tuple[str, str]:
        return self.dark if dark else self.light


def _flags(info: str) -> str:
    """The bracketed TCP flag list out of an Info string, or "".

    _tcp_info formats it as "52344 → 80 [SYN, ACK] Seq=…", so the flags are the
    first bracketed group. Scoping the search to that group is what keeps a
    hostname or payload fragment elsewhere in the line from reading as a flag.
    """
    start = info.find("[")
    if start == -1:
        return ""
    end = info.find("]", start)
    return info[start + 1:end] if end != -1 else ""


def is_bad(rec: PacketRecord) -> bool:
    """Best-effort "something is wrong with this packet" — see module docstring."""
    if DISSECTION_FAILED in rec.info:
        return True
    return "RST" in _flags(rec.info)


def _protocol(*names: str) -> Callable[[PacketRecord], bool]:
    wanted = frozenset(names)
    return lambda rec: rec.protocol in wanted


def _is_tls(rec: PacketRecord) -> bool:
    # TLS rows carry a version suffix ("TLSv1.2"); SSLv3 is the same family.
    return rec.protocol.startswith(("TLS", "SSL"))


#: Ordered, first match wins. Specific before general: HTTP and DNS ride on
#: TCP and UDP, so they have to be tested first or they would never be reached.
RULES: list[ColorRule] = [
    ColorRule("Bad packet", is_bad, ("#ffd7d7", "#7f0000"), ("#5c1f1f", "#ffd7d7")),
    ColorRule("HTTP", _protocol("HTTP"), ("#e4ffc7", "#1a1a1a"), ("#2f4020", "#dbf3bd")),
    ColorRule("DNS", _protocol("DNS"), ("#daeeff", "#1a1a1a"), ("#1f3346", "#cfe4f7")),
    ColorRule("TLS", _is_tls, ("#dcf2e8", "#1a1a1a"), ("#20403a", "#c8e8db")),
    ColorRule("ICMP", _protocol("ICMP"), ("#fce0ff", "#1a1a1a"), ("#40254a", "#ecd0f2")),
    ColorRule("ARP", _protocol("ARP"), ("#faf0d7", "#1a1a1a"), ("#463f22", "#f0e6c0")),
    ColorRule("TCP", _protocol("TCP"), ("#e7e6ff", "#1a1a1a"), ("#2b2b45", "#d8d7f0")),
    ColorRule("UDP", _protocol("UDP"), ("#d9f4ff", "#1a1a1a"), ("#1e3b45", "#cbe9f2")),
    ColorRule("IPv6", _protocol("IPv6"), ("#fff3d6", "#1a1a1a"), ("#453c22", "#f2e4c0")),
]

#: Returned when nothing matches: the row keeps the palette's own colours,
#: which is what makes an unstyled row correct in both themes for free.
NO_RULE = -1


def rule_index_for(rec: PacketRecord) -> int:
    """Index into RULES, or NO_RULE."""
    for index, rule in enumerate(RULES):
        if rule.match(rec):
            return index
    return NO_RULE


def colors_for(index: int, dark: bool) -> tuple[str, str] | None:
    """(background, foreground) for a rule index, or None for NO_RULE."""
    if 0 <= index < len(RULES):
        return RULES[index].colors(dark)
    return None
