#!/usr/bin/env python
"""Synthesize samples/sample.pcap: DNS lookups (v4 + v6), a complete HTTP/1.1
session (with one retransmitted segment to exercise dedup), and a stray UDP
packet. Deterministic — regenerate any time with:

    .venv/bin/python scripts/make_sample_pcap.py
"""

import os

from scapy.all import wrpcap
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

CLIENT_MAC = "aa:bb:cc:00:00:01"
GW_MAC = "aa:bb:cc:00:00:02"
CLIENT_IP = "10.0.0.5"
DNS_SERVER = "8.8.8.8"
WEB_SERVER = "93.184.216.34"
CLIENT_V6 = "2001:db8::5"
DNS_V6 = "2001:4860:4860::8888"

BASE_TIME = 1700000000.0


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

    # A plain UDP packet that is neither DNS nor HTTP
    stray = (eth() / IP(src="10.0.0.9", dst="10.0.0.255")
             / UDP(sport=40000, dport=40001) / Raw(b"hello-udp-broadcast"))
    stray.time = BASE_TIME + 0.7
    packets.append(stray)

    out = os.path.join(os.path.dirname(__file__), "..", "samples", "sample.pcap")
    out = os.path.normpath(out)
    wrpcap(out, packets)
    print(f"Wrote {len(packets)} packets to {out}")


if __name__ == "__main__":
    main()
