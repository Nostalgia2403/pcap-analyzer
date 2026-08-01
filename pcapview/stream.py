"""TCP stream identification and payload reassembly. Qt-free for headless tests.

Draft-level reassembly: segments are taken in capture order with retransmissions
deduplicated by (direction, seq). Out-of-order segments are not resequenced.
"""

from __future__ import annotations

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.packet import NoPayload, Packet, Padding

from .dissector import PacketRecord

CLIENT = 0
SERVER = 1


def _endpoints(pkt: Packet):
    ip = pkt[IP] if IP in pkt else pkt[IPv6]
    tcp = pkt[TCP]
    return (ip.src, tcp.sport), (ip.dst, tcp.dport)


def stream_key(pkt: Packet):
    """Canonical (order-independent) key identifying a TCP conversation."""
    if TCP not in pkt or (IP not in pkt and IPv6 not in pkt):
        return None
    src, dst = _endpoints(pkt)
    return tuple(sorted((src, dst)))


def reassemble_stream(records: list[PacketRecord], selected: PacketRecord):
    """Reconstruct the TCP conversation containing `selected`.

    Returns (chunks, client, server) where chunks is a list of
    (direction, bytes) in capture order and client/server are (host, port).
    The client is the source of the first packet seen in the stream.
    """
    key = stream_key(selected.pkt)
    if key is None:
        return [], None, None

    chunks = []
    seen_seqs = {CLIENT: set(), SERVER: set()}
    client = None
    for rec in records:
        pkt = rec.pkt
        if stream_key(pkt) != key:
            continue
        src, _dst = _endpoints(pkt)
        if client is None:
            client = src
        direction = CLIENT if src == client else SERVER
        tcp = pkt[TCP]
        if isinstance(tcp.payload, (NoPayload, Padding)):
            continue
        payload = bytes(tcp.payload)
        if not payload:
            continue
        if tcp.seq in seen_seqs[direction]:
            continue  # retransmission
        seen_seqs[direction].add(tcp.seq)
        chunks.append((direction, payload))

    server = key[0] if key[1] == client else key[1]
    return chunks, client, server
