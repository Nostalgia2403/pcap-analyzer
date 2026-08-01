#!/usr/bin/env python
"""Headless smoke tests: dissection, display filters, TCP stream reassembly.

Run with:  .venv/bin/python tests/test_smoke.py
No Qt required — exercises only the core (Qt-free) modules.
"""

import os
import sys

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(__file__), "..")))

from scapy.layers.inet import TCP, UDP  # noqa: E402

from pcapview.dissector import load_pcap, is_http  # noqa: E402
from pcapview.filters import FilterError, compile_filter  # noqa: E402
from pcapview.stream import CLIENT, SERVER, reassemble_stream  # noqa: E402

SAMPLE = os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..", "samples", "sample.pcap")
)

failures = []


def check(name, condition, detail=""):
    if condition:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name} {detail}")
        failures.append(name)


def main():
    print("== dissection ==")
    records = load_pcap(SAMPLE)
    check("packet count", len(records) == 19, f"(got {len(records)})")

    first = records[0]
    check("first packet is DNS", first.protocol == "DNS", f"(got {first.protocol})")
    check("DNS query info", "Standard query" in first.info and "example.com" in first.info,
          f"(got {first.info!r})")
    dns_resp = records[1]
    check("DNS response info",
          "response" in dns_resp.info and "93.184.216.34" in dns_resp.info,
          f"(got {dns_resp.info!r})")

    v6 = records[4]
    check("IPv6 DNS source", v6.src == "2001:db8::5", f"(got {v6.src})")
    check("AAAA in info", "AAAA" in v6.info, f"(got {v6.info!r})")

    http_reqs = [r for r in records if r.protocol == "HTTP" and "GET" in r.info]
    check("HTTP GET dissected", len(http_reqs) == 1
          and "GET /index.html HTTP/1.1" == http_reqs[0].info,
          f"(got {[r.info for r in http_reqs]})")
    http_resps = [r for r in records if r.protocol == "HTTP" and "200" in r.info]
    check("HTTP 200 dissected (incl. retransmission)", len(http_resps) == 2,
          f"(got {len(http_resps)})")

    syn = next(r for r in records if r.protocol == "TCP")
    check("TCP SYN info", "[SYN]" in syn.info and "52344 → 80" in syn.info,
          f"(got {syn.info!r})")

    print("== filters ==")

    def count(expr):
        pred = compile_filter(expr)
        return sum(1 for r in records if pred(r))

    ground_tcp = sum(1 for r in records if TCP in r.pkt)
    ground_udp = sum(1 for r in records if UDP in r.pkt)
    ground_http = sum(1 for r in records if is_http(r.pkt))

    check("tcp.port == 80", count("tcp.port == 80") == ground_tcp == 12)
    check("udp", count("udp") == ground_udp == 7)
    check("dns", count("dns") == 6)
    check("http", count("http") == ground_http == 3)
    check("ip.addr == 10.0.0.5", count("ip.addr == 10.0.0.5") == 16)
    check("ip.src == 8.8.8.8", count("ip.src == 8.8.8.8") == 2)
    check("ipv6.addr == 2001:db8::5", count("ipv6.addr == 2001:db8::5") == 2)
    check("tcp && !http", count("tcp && !http") == ground_tcp - ground_http == 9)
    check("dns || http", count("dns || http") == 9)
    check("udp.port == 53 and ipv6", count("udp.port == 53 and ipv6") == 2)
    check("frame.len > 300", count("frame.len > 300")
          == sum(1 for r in records if r.length > 300))
    check("parenthesized", count("(dns || http) && ip") == 7)  # v6 DNS excluded
    check("ip.addr != 10.0.0.5",
          count("ip.addr != 10.0.0.5")
          == sum(1 for r in records
                 if r.pkt.haslayer("IP")
                 and r.pkt["IP"].src != "10.0.0.5" and r.pkt["IP"].dst != "10.0.0.5"))
    check("blank filter is None", compile_filter("   ") is None)

    for bad in ("bogus == 1", "tcp &&", "ip.addr == notanip", "tcp.port == x",
                "(dns", "ip.addr > 10.0.0.1"):
        try:
            compile_filter(bad)
            check(f"rejects {bad!r}", False)
        except FilterError:
            check(f"rejects {bad!r}", True)

    print("== follow tcp stream ==")
    get_rec = http_reqs[0]
    chunks, client, server = reassemble_stream(records, get_rec)
    check("client endpoint", client == ("10.0.0.5", 52344), f"(got {client})")
    check("server endpoint", server == ("93.184.216.34", 80), f"(got {server})")
    check("chunk count (retransmission deduped)", len(chunks) == 2,
          f"(got {len(chunks)})")
    client_data = b"".join(p for d, p in chunks if d == CLIENT)
    server_data = b"".join(p for d, p in chunks if d == SERVER)
    check("request reassembled", b"GET /index.html" in client_data
          and b"User-Agent: pcapview-sample/1.0" in client_data)
    check("response reassembled", b"200 OK" in server_data
          and b"Hello from pcapview sample" in server_data)
    check("body appears exactly once",
          server_data.count(b"Hello from pcapview sample") == 1)

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s): {failures}")
        return 1
    print("ALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
