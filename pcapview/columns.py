"""Column specs for the packet list — the single source of truth for what a
column is called, how wide it starts, and how its text is derived.

Qt-free on purpose: the extractors are plain functions of a PacketRecord, so
the headless tests can assert on column text without a QApplication. The model
turns a resolved layout into rows; nothing else knows column indices.

Adding a column means adding one ColumnSpec to COLUMN_SPECS. It is then
offered in the header's right-click menu automatically; add its key to
DEFAULT_LAYOUT only if it should be on for a first-run user.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable

from scapy.layers.inet import TCP, UDP

from .dissector import PacketRecord, tls_sni


@dataclass(frozen=True)
class ColumnSpec:
    key: str                                  # stable id, persisted in prefs
    title: str                                # header text
    width: int                                # default width in px
    align_right: bool
    extract: Callable[[PacketRecord], str]


def _ports(rec: PacketRecord) -> tuple[str, str]:
    """(source, destination) port as text, or ("", "") for a portless packet.

    Reads the packet rather than the record because PacketRecord carries no
    port fields, and adding them would mean touching the dissector. The cost is
    paid per *visible* cell only, which is why these columns are off by
    default.
    """
    for layer in (TCP, UDP):
        if layer in rec.pkt:
            hdr = rec.pkt[layer]
            return str(hdr.sport), str(hdr.dport)
    return "", ""


def _sni(rec: PacketRecord) -> str:
    try:
        return tls_sni(rec.pkt) or ""
    except Exception:
        # Same contract as the rest of the viewer: a packet we cannot read is
        # a blank cell, never a traceback into the paint loop.
        return ""


_SPEC_LIST = [
    ColumnSpec("no", "No.", 60, True, lambda r: str(r.number)),
    ColumnSpec("time", "Time", 100, True, lambda r: f"{r.time:.6f}"),
    ColumnSpec("src", "Source", 220, False, lambda r: r.src),
    ColumnSpec("dst", "Destination", 220, False, lambda r: r.dst),
    ColumnSpec("proto", "Protocol", 80, False, lambda r: r.protocol),
    ColumnSpec("len", "Length", 70, True, lambda r: str(r.length)),
    ColumnSpec("info", "Info", 400, False, lambda r: r.info),
    # Optional, off by default — each costs a layer lookup per visible cell.
    ColumnSpec("sport", "Src Port", 80, True, lambda r: _ports(r)[0]),
    ColumnSpec("dport", "Dst Port", 80, True, lambda r: _ports(r)[1]),
    ColumnSpec("sni", "TLS SNI", 200, False, _sni),
]

COLUMN_SPECS: dict[str, ColumnSpec] = {spec.key: spec for spec in _SPEC_LIST}

#: What a first-run user sees — the seven columns PcapView has always had.
DEFAULT_LAYOUT: list[str] = ["no", "time", "src", "dst", "proto", "len", "info"]


def resolve_layout(keys: Iterable[str]) -> list[ColumnSpec]:
    """Turn persisted column keys into specs, tolerating anything.

    A saved layout outlives the version that wrote it, so an unknown key means
    a column this build no longer has — drop it rather than fail to launch. An
    empty result (corrupt prefs, or every column hidden) falls back to the
    defaults, because a packet list with zero columns is unusable and the user
    would have no header left to right-click.
    """
    seen = set()
    specs = []
    for key in keys:
        if key in COLUMN_SPECS and key not in seen:
            seen.add(key)
            specs.append(COLUMN_SPECS[key])
    if not specs:
        specs = [COLUMN_SPECS[key] for key in DEFAULT_LAYOUT]
    return specs
