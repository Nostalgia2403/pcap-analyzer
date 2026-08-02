"""Pcap loading and per-packet dissection built on scapy.

This module is intentionally Qt-free so it can be exercised by headless tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scapy.all import rdpcap
from scapy.layers.dns import DNS, dnsqtypes
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse  # noqa: F401  (import binds HTTP to port 80)
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import NoPayload, Packet, Padding, Raw


@dataclass
class PacketRecord:
    number: int          # 1-based, capture order
    time: float          # seconds relative to first packet
    src: str
    dst: str
    protocol: str
    length: int
    info: str
    raw: bytes
    pkt: Packet = field(repr=False)


def dissect_packet(pkt: Packet, number: int, base_time: float) -> PacketRecord:
    """Dissect one packet into a PacketRecord.

    Shared by file loading and live capture so both produce identical columns.
    `base_time` is the capture's first-packet timestamp; times are relative to it.
    """
    return PacketRecord(
        number=number,
        time=float(pkt.time) - base_time,
        src=_src(pkt),
        dst=_dst(pkt),
        protocol=top_protocol(pkt),
        length=len(bytes(pkt)),
        info=_info(pkt),
        raw=bytes(pkt),
        pkt=pkt,
    )


def load_pcap(path: str) -> list[PacketRecord]:
    """Read a .pcap/.pcapng file and dissect every packet into a PacketRecord."""
    packets = rdpcap(path)
    first_time = float(packets[0].time) if packets else 0.0
    return [dissect_packet(pkt, i, first_time)
            for i, pkt in enumerate(packets, start=1)]


def _src(pkt: Packet) -> str:
    if IP in pkt:
        return pkt[IP].src
    if IPv6 in pkt:
        return pkt[IPv6].src
    if ARP in pkt:
        return pkt[ARP].psrc
    if Ether in pkt:
        return pkt[Ether].src
    return ""


def _dst(pkt: Packet) -> str:
    if IP in pkt:
        return pkt[IP].dst
    if IPv6 in pkt:
        return pkt[IPv6].dst
    if ARP in pkt:
        return pkt[ARP].pdst
    if Ether in pkt:
        return pkt[Ether].dst
    return ""


def is_http(pkt: Packet) -> bool:
    return HTTPRequest in pkt or HTTPResponse in pkt


def top_protocol(pkt: Packet) -> str:
    if is_http(pkt):
        return "HTTP"
    if DNS in pkt:
        return "DNS"
    if TCP in pkt:
        return "TCP"
    if UDP in pkt:
        return "UDP"
    if ICMP in pkt:
        return "ICMP"
    if ARP in pkt:
        return "ARP"
    if IPv6 in pkt:
        return "IPv6"
    if IP in pkt:
        return "IPv4"
    return "ETH"


_TCP_FLAG_NAMES = [
    ("F", "FIN"), ("S", "SYN"), ("R", "RST"), ("P", "PSH"),
    ("A", "ACK"), ("U", "URG"), ("E", "ECE"), ("C", "CWR"),
]


def _tcp_flag_str(tcp: TCP) -> str:
    raw = str(tcp.flags)
    names = [long for short, long in _TCP_FLAG_NAMES if short in raw]
    return ", ".join(names) if names else "NONE"


def _decode(value) -> str:
    if isinstance(value, bytes):
        return value.decode("latin-1", errors="replace")
    return str(value)


def _dns_info(pkt: Packet) -> str:
    dns = pkt[DNS]
    parts = []
    if dns.qr:
        parts.append(f"Standard query response 0x{dns.id:04x}")
    else:
        parts.append(f"Standard query 0x{dns.id:04x}")
    if dns.qd:
        for q in dns.qd:
            qtype = dnsqtypes.get(q.qtype, str(q.qtype))
            qname = _decode(q.qname).rstrip(".")
            parts.append(f"{qtype} {qname}")
    if dns.qr and dns.an:
        for rr in dns.an:
            rtype = dnsqtypes.get(rr.type, str(rr.type))
            parts.append(f"{rtype} {_decode(rr.rdata).rstrip('.')}")
    return " ".join(parts)


def _http_info(pkt: Packet) -> str:
    if HTTPRequest in pkt:
        req = pkt[HTTPRequest]
        return f"{_decode(req.Method)} {_decode(req.Path)} {_decode(req.Http_Version)}"
    resp = pkt[HTTPResponse]
    return f"{_decode(resp.Http_Version)} {_decode(resp.Status_Code)} {_decode(resp.Reason_Phrase)}"


def _tcp_info(pkt: Packet) -> str:
    tcp = pkt[TCP]
    payload_len = len(bytes(tcp.payload)) if not isinstance(tcp.payload, (NoPayload, Padding)) else 0
    return (
        f"{tcp.sport} → {tcp.dport} [{_tcp_flag_str(tcp)}] "
        f"Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window} Len={payload_len}"
    )


def _info(pkt: Packet) -> str:
    try:
        if is_http(pkt):
            return _http_info(pkt)
        if DNS in pkt:
            return _dns_info(pkt)
        if TCP in pkt:
            return _tcp_info(pkt)
        if UDP in pkt:
            udp = pkt[UDP]
            return f"{udp.sport} → {udp.dport} Len={udp.len}"
        if ARP in pkt:
            return pkt.sprintf("%ARP.op% %ARP.psrc% -> %ARP.pdst%")
        return pkt.summary()
    except Exception:
        # Malformed/unexpected packets must never break the packet list.
        return pkt.summary()


def build_layer_tree(pkt: Packet) -> list[tuple[str, list[tuple[str, str]]]]:
    """Walk the packet's layers, returning (layer_name, [(field, value_repr), ...])."""
    layers = []
    layer = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        if isinstance(layer, (Raw, Padding)):
            data = bytes(layer.load)
            preview = data[:80].decode("latin-1", errors="replace")
            preview = "".join(c if c.isprintable() else "·" for c in preview)
            name = "Padding" if isinstance(layer, Padding) else f"Data ({len(data)} bytes)"
            layers.append((name, [("data", preview)]))
        else:
            fields = []
            for f in layer.fields_desc:
                val = layer.getfieldval(f.name)
                if val is None:
                    continue
                try:
                    rep = f.i2repr(layer, val)
                except Exception:
                    rep = repr(val)
                fields.append((f.name, rep))
            layers.append((layer.name, fields))
        layer = layer.payload
    return layers
