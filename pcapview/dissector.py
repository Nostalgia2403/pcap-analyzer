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

# scapy ships TLS opt-in. Importing the record module runs its bind_layers for
# TCP/443, which is all we need; scapy's load_layer("tls") would do the same but
# also injects ~500 names into builtins, where a typo could silently resolve.
from scapy.layers.tls.extensions import TLS_Ext_ServerName
from scapy.layers.tls.record import TLS, _TLSEncryptedContent
from scapy.layers.tls.record_tls13 import TLS13

# Record layers of both generations; TLS13 is a sibling class, not a TLS subclass.
_TLS_RECORD_CLASSES = (TLS, TLS13)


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


# --- TLS ------------------------------------------------------------------
# Only the cleartext parts are dissected: the record layer and the handshake
# messages that precede key exchange. Encrypted payloads are labeled, never read.

TLS_PORT = 443

_TLS_VERSIONS = {
    0x0300: "SSLv3",
    0x0301: "TLSv1",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}

_TLS_CONTENT_TYPES = {20: "Change Cipher Spec", 21: "Alert",
                      22: "Handshake", 23: "Application Data"}

# Handshake msgtype -> Wireshark's Info-column wording.
_TLS_HANDSHAKE_NAMES = {
    0: "Hello Request", 1: "Client Hello", 2: "Server Hello",
    3: "Hello Verify Request", 4: "New Session Ticket", 5: "End of Early Data",
    8: "Encrypted Extensions", 11: "Certificate", 12: "Server Key Exchange",
    13: "Certificate Request", 14: "Server Hello Done", 15: "Certificate Verify",
    16: "Client Key Exchange", 20: "Finished", 24: "Key Update",
}

_TLS_MAX_RECORD = 0x4000 + 2048  # RFC 5246 plaintext limit plus expansion slack

# Cap on the labels an Info cell may list — parsed records and leftover ones
# alike — so a crafted capture cannot turn one cell into a megabyte of text.
_MAX_INFO_LABELS = 8

# A record header is present but its body runs past the end of this segment.
SEGMENT_INFO = "[TLS segment of a reassembled PDU]"
# No record header at all: the middle of a record whose start we did not see,
# or simply traffic on 443 that is not TLS. Per-packet dissection cannot tell
# these apart — Wireshark shows both as continuation data too.
CONTINUATION_INFO = "Continuation Data"


def _tls_records(pkt: Packet) -> list[Packet]:
    """The TLS records chained in this packet (a segment may carry several)."""
    records = []
    layer = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        if isinstance(layer, _TLS_RECORD_CLASSES):
            records.append(layer)
        layer = layer.payload
    return records


def _looks_like_tls_record(data: bytes) -> bool:
    """Weak byte-signature test for a record header; callers must add a guard."""
    if len(data) < 5:
        return False
    if data[0] not in _TLS_CONTENT_TYPES or data[1] != 0x03 or data[2] > 0x04:
        return False
    # Zero-length records are legal — OpenSSL's 1/n-1 splitting emits them.
    return int.from_bytes(data[3:5], "big") <= _TLS_MAX_RECORD


def _looks_like_record_prefix(data: bytes) -> bool:
    """A record header itself cut short by the end of the segment."""
    if not data or data[0] not in _TLS_CONTENT_TYPES:
        return False
    if len(data) > 1 and data[1] != 0x03:
        return False
    return not (len(data) > 2 and data[2] > 0x04)


def _tcp_payload_len(pkt: Packet) -> int:
    """TCP payload length per the IP header, or -1 when it cannot be trusted.

    Ethernet pads frames up to a 60-byte minimum, and scapy hands that padding
    back as trailing bytes indistinguishable from a payload. Only the IP header
    knows where the real payload ends — without this, every bare ACK/SYN/FIN of
    a real (padded) HTTPS capture looks like it carries TLS data.
    """
    tcp_header = (pkt[TCP].dataofs or 5) * 4
    if IP in pkt:
        ip = pkt[IP]
        if not ip.len or not ip.ihl:
            return -1
        return ip.len - ip.ihl * 4 - tcp_header
    if IPv6 in pkt:
        ipv6 = pkt[IPv6]
        if ipv6.nh != 6:  # extension headers are counted in plen too
            return -1
        return ipv6.plen - tcp_header
    return -1


def _unparsed_tail(pkt: Packet) -> bytes:
    """TCP payload bytes left over after the records scapy managed to parse.

    Restricted to TCP/443: what remains here is either a record split across
    segments or unrecognized data, and neither can be identified from its bytes
    with any confidence, so the port is the guard. scapy hands the leftovers
    back as Raw, Padding, or _TLSEncryptedContent (a Raw subclass) depending on
    where the cut fell. The payload chain is walked by isinstance rather than
    with `in`, which descends into a record's parsed messages and would treat a
    complete record's content as leftover bytes. Link-layer padding is trimmed
    off the end using the IP header's own idea of the payload length.
    """
    if TCP not in pkt:
        return b""
    tcp = pkt[TCP]
    if TLS_PORT not in (tcp.sport, tcp.dport):
        return b""
    layer = tcp.payload
    while isinstance(layer, _TLS_RECORD_CLASSES):
        layer = layer.payload
    if not isinstance(layer, (Raw, Padding)):
        return b""
    tail = bytes(layer)
    payload_len = _tcp_payload_len(pkt)
    if payload_len >= 0:
        # bytes(layer) runs to the end of the frame, padding included; the tail
        # starts this far into the payload, so that much of the budget is spent.
        consumed = len(bytes(tcp.payload)) - len(tail)
        tail = tail[:max(0, payload_len - consumed)]
    return tail


def _describe_tail(data: bytes) -> list[str]:
    """Label the leftover bytes: whole records, then any partial one.

    scapy stops parsing a segment at the first record it cannot decode — after
    a ChangeCipherSpec, say — so the remainder often holds records that are
    complete, just opaque. Walking the length fields distinguishes those from a
    record genuinely cut short by the end of the segment.
    """
    labels = []
    offset = 0
    while offset < len(data):
        if len(labels) >= _MAX_INFO_LABELS:
            labels.append("…")  # a crafted segment can hold thousands of these
            break
        header = data[offset:offset + 5]
        if len(header) < 5:
            # Not even a whole header: still a continued record if it starts
            # like one, otherwise bytes we simply cannot account for.
            labels.append(SEGMENT_INFO if _looks_like_record_prefix(header)
                          else CONTINUATION_INFO)
            break
        if not _looks_like_tls_record(header):
            labels.append(CONTINUATION_INFO)
            break
        declared = int.from_bytes(header[3:5], "big")
        if offset + 5 + declared > len(data):
            labels.append(SEGMENT_INFO)
            break
        labels.append("Encrypted Handshake Message" if header[0] == 22
                      else _TLS_CONTENT_TYPES[header[0]])
        offset += 5 + declared
    return labels


def is_tls(pkt: Packet) -> bool:
    try:
        return bool(_tls_records(pkt)) or bool(_unparsed_tail(pkt))
    except Exception:
        # Runs from top_protocol() and the `tls` filter atom, neither of which
        # is wrapped by a caller — a hostile packet must not break the list.
        return False


def tls_sni(pkt: Packet) -> str | None:
    """The server name from a ClientHello's SNI extension, if present."""
    try:
        for record in _tls_records(pkt):
            for msg in getattr(record, "msg", None) or []:
                for ext in getattr(msg, "ext", None) or []:
                    if not isinstance(ext, TLS_Ext_ServerName):
                        continue
                    for entry in getattr(ext, "servernames", None) or []:
                        name = getattr(entry, "servername", None)
                        if name:
                            return _decode(name)
    except Exception:
        return None
    return None


def tls_handshake_types(pkt: Packet) -> list[int]:
    """msgtype of every handshake message in the packet (1=ClientHello, ...)."""
    types = []
    try:
        for record in _tls_records(pkt):
            if getattr(record, "type", None) != 22:
                continue
            for msg in getattr(record, "msg", None) or []:
                msgtype = getattr(msg, "msgtype", None)
                if msgtype is not None:
                    types.append(msgtype)
    except Exception:
        return types  # filters evaluate this outside any try; never propagate
    return types


def _tls_negotiated_version(pkt: Packet) -> int | None:
    """Version from a supported_versions extension, which overrides the record."""
    try:
        for record in _tls_records(pkt):
            for msg in getattr(record, "msg", None) or []:
                for ext in getattr(msg, "ext", None) or []:
                    versions = getattr(ext, "versions", None)
                    if versions:
                        known = [v for v in versions if v in _TLS_VERSIONS]
                        if known:
                            return max(known)
                    version = getattr(ext, "version", None)
                    if version in _TLS_VERSIONS:
                        return version
    except Exception:
        return None
    return None


def tls_protocol(pkt: Packet) -> str:
    """Version-qualified label for the packet list, e.g. 'TLSv1.2'."""
    negotiated = _tls_negotiated_version(pkt)
    if negotiated is not None:
        return _TLS_VERSIONS[negotiated]
    for record in _tls_records(pkt):
        label = _TLS_VERSIONS.get(getattr(record, "version", None))
        if label:
            return label
    return "TLS"  # continuation/truncated segments carry no parseable version


def _tls_handshake_name(msg: Packet) -> str:
    msgtype = getattr(msg, "msgtype", None)
    if msgtype is None:
        # A handshake record after key exchange decodes as opaque bytes.
        return "Encrypted Handshake Message"
    return _TLS_HANDSHAKE_NAMES.get(msgtype, f"Handshake Message ({msgtype})")


def _tls_record_summaries(record: Packet, pkt: Packet) -> list[str]:
    ctype = getattr(record, "type", None)
    if ctype == 22:
        parts = []
        for msg in getattr(record, "msg", None) or []:
            name = _tls_handshake_name(msg)
            if getattr(msg, "msgtype", None) == 1:
                sni = tls_sni(pkt)
                if sni:
                    name = f"{name} (SNI={sni})"
            parts.append(name)
        return parts or ["Encrypted Handshake Message"]
    label = _TLS_CONTENT_TYPES.get(ctype)
    return [label] if label else [f"Record (content type {ctype})"]


def _tls_info(pkt: Packet) -> str:
    parts = []
    for record in _tls_records(pkt):
        parts.extend(_tls_record_summaries(record, pkt))
        if len(parts) > _MAX_INFO_LABELS:
            break
    parts.extend(_describe_tail(_unparsed_tail(pkt)))
    if not parts:
        return CONTINUATION_INFO
    if len(parts) > _MAX_INFO_LABELS:
        # Keep the final label: when a segment ends mid-record that is the
        # marker saying so, and it is the most useful thing in the line.
        parts = parts[:_MAX_INFO_LABELS - 1] + ["…", parts[-1]]
    return ", ".join(parts)


def top_protocol(pkt: Packet) -> str:
    if is_http(pkt):
        return "HTTP"
    if DNS in pkt:
        return "DNS"
    if is_tls(pkt):
        return tls_protocol(pkt)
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
        if is_tls(pkt):
            return _tls_info(pkt)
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


def _field_repr(layer: Packet, field, value) -> str:
    """Render one field's value, surviving anything scapy mis-parsed.

    repr() is not a safe fallback on its own: for a field holding packets it
    re-enters the same i2repr that just failed, so a malformed sub-layer (a
    truncated SNI entry, say) would raise a second time.
    """
    try:
        return field.i2repr(layer, value)
    except Exception:
        pass
    try:
        return repr(value)
    except Exception:
        return "<malformed>"


def _field_rows(layer: Packet, skip: tuple[str, ...] = ()) -> list[tuple[str, str]]:
    """Generic field walk: (name, repr) for every set field of one layer."""
    rows = []
    for f in layer.fields_desc:
        if f.name in skip:
            continue
        try:
            val = layer.getfieldval(f.name)
        except Exception:
            continue
        if val is None:
            continue
        rows.append((f.name, _field_repr(layer, f, val)))
    return rows


def _tls_record_entries(record: Packet, pkt: Packet):
    """A TLS record plus one entry per handshake message it carries.

    The messages hang off the record's `msg` field rather than the payload
    chain, so the generic walk would collapse them into one unreadable repr.
    """
    # `msg` is replaced by the per-message entries below.
    yield (record.name, _field_rows(record, skip=("msg",)))
    for msg in getattr(record, "msg", None) or []:
        name = _tls_handshake_name(msg) if getattr(record, "type", None) == 22 else msg.name
        if isinstance(msg, (Raw, Padding)):
            yield (f"TLS {name} ({len(bytes(msg))} bytes)", [])
            continue
        rows = _field_rows(msg)
        if getattr(msg, "msgtype", None) == 1:
            sni = tls_sni(pkt)
            if sni:
                rows.append(("server_name (SNI)", sni))
        yield (f"TLS {name}", rows)


def build_layer_tree(pkt: Packet) -> list[tuple[str, list[tuple[str, str]]]]:
    """Walk the packet's layers, returning (layer_name, [(field, value_repr), ...])."""
    layers = []
    layer = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        # The detail pane renders this from a Qt selection slot, so a layer
        # scapy mis-parsed must degrade to a placeholder, never raise.
        try:
            layers.extend(_layer_entries(layer, pkt))
        except Exception:
            layers.append((getattr(layer, "name", "Unknown"),
                           [("", "<could not be dissected>")]))
        layer = layer.payload
    return layers


def _layer_entries(layer: Packet, pkt: Packet) -> list[tuple[str, list]]:
    """The detail-tree entries contributed by a single layer."""
    if isinstance(layer, _TLS_RECORD_CLASSES):
        return list(_tls_record_entries(layer, pkt))
    if isinstance(layer, _TLSEncryptedContent):
        # Subclasses Raw, so this must precede the Raw case below.
        return [(f"TLS Encrypted Data ({len(bytes(layer))} bytes)", [])]
    if isinstance(layer, (Raw, Padding)):
        data = bytes(layer.load)
        preview = data[:80].decode("latin-1", errors="replace")
        preview = "".join(c if c.isprintable() else "·" for c in preview)
        name = "Padding" if isinstance(layer, Padding) else f"Data ({len(data)} bytes)"
        return [(name, [("data", preview)])]
    return [(layer.name, _field_rows(layer))]
