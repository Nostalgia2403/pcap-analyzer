#!/usr/bin/env python
"""Synthesize samples/sample.pcap: DNS lookups (v4 + v6), a complete HTTP/1.1
session (with one retransmitted segment to exercise dedup), a TLS 1.2 handshake
with SNI, and a stray UDP packet. Deterministic — regenerate any time with:

    .venv/bin/python scripts/make_sample_pcap.py
"""

import os

from scapy.all import wrpcap
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Padding, Raw

# Importing the TLS record module is enough to bind it to TCP/443; scapy's
# load_layer("tls") would also dump ~500 names into builtins.
from scapy.layers.tls.extensions import TLS_Ext_ServerName, ServerName  # noqa: E402
from scapy.layers.tls.handshake import (  # noqa: E402
    TLSClientHello,
    TLSClientKeyExchange,
    TLSServerHello,
    TLSServerHelloDone,
)
from scapy.layers.tls.record import (  # noqa: E402
    TLS,
    TLSApplicationData,
    TLSChangeCipherSpec,
)

CLIENT_MAC = "aa:bb:cc:00:00:01"
GW_MAC = "aa:bb:cc:00:00:02"
CLIENT_IP = "10.0.0.5"
DNS_SERVER = "8.8.8.8"
WEB_SERVER = "93.184.216.34"
CLIENT_V6 = "2001:db8::5"
DNS_V6 = "2001:4860:4860::8888"

BASE_TIME = 1700000000.0

# Ethernet's minimum frame; NICs pad anything shorter. The TLS session below
# pads its payload-less frames so the sample looks like a real capture — an
# unpadded ACK would not exercise the dissector's padding handling.
ETHERNET_MIN_FRAME = 60


def pad_to_min(pkt):
    short = ETHERNET_MIN_FRAME - len(bytes(pkt))
    return pkt / Padding(b"\x00" * short) if short > 0 else pkt


def eth(reverse=False):
    if reverse:
        return Ether(src=GW_MAC, dst=CLIENT_MAC)
    return Ether(src=CLIENT_MAC, dst=GW_MAC)


def dns_pair(sport, txid, qname, qtype, rdata, t):
    query = (eth() / IP(src=CLIENT_IP, dst=DNS_SERVER)
             / UDP(sport=sport, dport=53)
             / DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype=qtype)))
    answer = (eth(True) / IP(src=DNS_SERVER, dst=CLIENT_IP)
              / UDP(sport=53, dport=sport)
              / DNS(id=txid, qr=1, rd=1, ra=1,
                    qd=DNSQR(qname=qname, qtype=qtype),
                    an=DNSRR(rrname=qname, type=qtype, ttl=300, rdata=rdata)))
    query.time, answer.time = t, t + 0.021
    return [query, answer]


def tls_session(t0):
    """A TLS 1.2 session to example.com: full handshake, one application-data
    record, teardown. The server's Certificate deliberately spans two TCP
    segments, the way a real certificate chain does, so the dissector's
    graceful degradation for split records has deterministic coverage.
    """
    sport, dport = 52346, 443
    c_next, s_next = 20000, 70000

    def c2s(flags, payload=b""):
        nonlocal c_next
        ack = 0 if flags == "S" else s_next
        p = (eth() / IP(src=CLIENT_IP, dst=WEB_SERVER)
             / TCP(sport=sport, dport=dport, flags=flags, seq=c_next, ack=ack))
        c_next += len(payload) + (1 if set(flags) & {"S", "F"} else 0)
        return p / Raw(payload) if payload else pad_to_min(p)

    def s2c(flags, payload=b""):
        nonlocal s_next
        p = (eth(True) / IP(src=WEB_SERVER, dst=CLIENT_IP)
             / TCP(sport=dport, dport=sport, flags=flags, seq=s_next, ack=c_next))
        s_next += len(payload) + (1 if set(flags) & {"S", "F"} else 0)
        return p / Raw(payload) if payload else pad_to_min(p)

    # The Hello messages seed themselves from the clock and os.urandom unless
    # every random field is pinned, which would make each run rewrite the pcap.
    client_hello = bytes(TLS(msg=[TLSClientHello(
        version=0x0303,
        gmt_unix_time=int(BASE_TIME),
        random_bytes=b"\xc1" * 28,
        sid=b"",
        ciphers=[0xC02F, 0xC030, 0x009C],
        ext=[TLS_Ext_ServerName(
            servernames=[ServerName(servername=b"example.com")])],
    )]))
    server_hello = bytes(TLS(msg=[TLSServerHello(
        version=0x0303,
        gmt_unix_time=int(BASE_TIME),
        random_bytes=b"\x5e" * 28,
        sid=bytes(range(32)),
        cipher=0xC02F,
    )]))
    hello_done = bytes(TLS(msg=[TLSServerHelloDone()]))

    # An opaque certificate chain, framed as a well-formed handshake record so
    # the split below looks exactly like a real one on the wire.
    chain = bytes(range(256)) * 4
    cert_msg = b"\x0b" + len(chain).to_bytes(3, "big") + chain
    cert_record = b"\x16\x03\x03" + len(cert_msg).to_bytes(2, "big") + cert_msg
    cert_head, cert_tail = cert_record[:400], cert_record[400:]

    key_exchange = (bytes(TLS(msg=[TLSClientKeyExchange()]))
                    + bytes(TLS(type=20, msg=[TLSChangeCipherSpec()]))
                    + _encrypted_handshake(b"\x11"))
    server_finished = (bytes(TLS(type=20, msg=[TLSChangeCipherSpec()]))
                       + _encrypted_handshake(b"\x22"))
    app_data = bytes(TLS(type=23, version=0x0303,
                         msg=[TLSApplicationData(data=b"\x5a" * 96)]))

    session = [
        c2s("S"),
        s2c("SA"),
        c2s("A"),
        c2s("PA", client_hello),
        s2c("PA", server_hello + cert_head),   # complete record + a split one
        s2c("PA", cert_tail),                  # continuation of the certificate
        s2c("PA", hello_done),
        c2s("PA", key_exchange),
        s2c("PA", server_finished),
        s2c("PA", app_data),
        c2s("FA"),
        s2c("A"),
        s2c("FA"),
        c2s("A"),
    ]
    for j, p in enumerate(session):
        p.time = t0 + j * 0.012
    return session


def _encrypted_handshake(filler):
    """A handshake record whose content is already encrypted (a Finished)."""
    body = filler * 40
    return b"\x16\x03\x03" + len(body).to_bytes(2, "big") + body


def main():
    packets = []

    packets += dns_pair(33333, 0x1A2B, "example.com", "A", WEB_SERVER, BASE_TIME)
    packets += dns_pair(33334, 0x1A2C, "api.github.com", "A", "140.82.112.6",
                        BASE_TIME + 0.15)

    # AAAA lookup carried over IPv6
    q6 = (eth() / IPv6(src=CLIENT_V6, dst=DNS_V6)
          / UDP(sport=33335, dport=53)
          / DNS(id=0x1A2D, rd=1, qd=DNSQR(qname="example.com", qtype="AAAA")))
    a6 = (eth(True) / IPv6(src=DNS_V6, dst=CLIENT_V6)
          / UDP(sport=53, dport=33335)
          / DNS(id=0x1A2D, qr=1, rd=1, ra=1,
                qd=DNSQR(qname="example.com", qtype="AAAA"),
                an=DNSRR(rrname="example.com", type="AAAA", ttl=300,
                         rdata="2606:2800:220:1:248:1893:25c8:1946")))
    q6.time, a6.time = BASE_TIME + 0.3, BASE_TIME + 0.322
    packets += [q6, a6]

    # HTTP/1.1 session: handshake, GET, 200 response (+1 retransmission), teardown
    sport, dport = 52344, 80
    c_isn, s_isn = 1000, 5000
    request = (b"GET /index.html HTTP/1.1\r\n"
               b"Host: example.com\r\n"
               b"User-Agent: pcapview-sample/1.0\r\n"
               b"Accept: */*\r\n\r\n")
    body = (b"<html><head><title>Example</title></head>"
            b"<body><h1>Hello from pcapview sample</h1></body></html>")
    response = (b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html\r\n"
                b"Server: sample/1.0\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)

    def c2s(flags, seq, ack, payload=b""):
        p = (eth() / IP(src=CLIENT_IP, dst=WEB_SERVER)
             / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack))
        return p / Raw(payload) if payload else p

    def s2c(flags, seq, ack, payload=b""):
        p = (eth(True) / IP(src=WEB_SERVER, dst=CLIENT_IP)
             / TCP(sport=dport, dport=sport, flags=flags, seq=seq, ack=ack))
        return p / Raw(payload) if payload else p

    http = [
        c2s("S", c_isn, 0),
        s2c("SA", s_isn, c_isn + 1),
        c2s("A", c_isn + 1, s_isn + 1),
        c2s("PA", c_isn + 1, s_isn + 1, request),
        s2c("A", s_isn + 1, c_isn + 1 + len(request)),
        s2c("PA", s_isn + 1, c_isn + 1 + len(request), response),
        s2c("PA", s_isn + 1, c_isn + 1 + len(request), response),  # retransmission
        c2s("A", c_isn + 1 + len(request), s_isn + 1 + len(response)),
        c2s("FA", c_isn + 1 + len(request), s_isn + 1 + len(response)),
        s2c("A", s_isn + 1 + len(response), c_isn + 2 + len(request)),
        s2c("FA", s_isn + 1 + len(response), c_isn + 2 + len(request)),
        c2s("A", c_isn + 2 + len(request), s_isn + 2 + len(response)),
    ]
    for j, p in enumerate(http):
        p.time = BASE_TIME + 0.5 + j * 0.01
    packets += http

    packets += tls_session(BASE_TIME + 1.0)

    # A plain UDP packet that is neither DNS nor HTTP
    stray = (eth() / IP(src="10.0.0.9", dst="10.0.0.255")
             / UDP(sport=40000, dport=40001) / Raw(b"hello-udp-broadcast"))
    stray.time = BASE_TIME + 1.3  # after the TLS session, so time never goes backwards
    packets.append(stray)

    out = os.path.join(os.path.dirname(__file__), "..", "samples", "sample.pcap")
    out = os.path.normpath(out)
    wrpcap(out, packets)
    print(f"Wrote {len(packets)} packets to {out}")


if __name__ == "__main__":
    main()
