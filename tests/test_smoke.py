#!/usr/bin/env python
"""Headless smoke tests: dissection, display filters, TCP stream reassembly.

Run with:  .venv/bin/python tests/test_smoke.py
No Qt required — exercises only the core (Qt-free) modules.
"""

import logging
import os
import sys
import threading
import time

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(__file__), "..")))

from scapy.layers.inet import TCP, UDP  # noqa: E402

from tests.fakes import FakeBpfSocket  # noqa: E402
from pcapview.capture import (  # noqa: E402
    CaptureError,
    CaptureSession,
    list_interfaces,
    wrap_socket_error,
)
from pcapview.dissector import dissect_packet, load_pcap, is_http  # noqa: E402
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


def wait_until(predicate, timeout=3.0, interval=0.02):
    """Poll until predicate() is true; returns its final value."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()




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

    print("== live capture (headless, fake socket) ==")

    interfaces = list_interfaces()
    names = [name for name, _desc in interfaces]
    check("interfaces enumerated", len(names) > 0, f"(got {names[:6]})")
    check("loopback listed", "lo0" in names, f"(got {names})")
    real_nics = [n for n in names if n.startswith("en")]
    if real_nics:
        check("real NICs sorted first", names[0].startswith("en"), f"(got {names[0]})")
        check("descriptions present",
              all(isinstance(d, str) and d for _n, d in interfaces))

    sample_packets = [r.pkt for r in records[:10]]

    session = CaptureSession("fake0",
                             socket_factory=lambda **kw: FakeBpfSocket(sample_packets))
    session.start()
    wait_until(lambda: session.pending_count >= len(sample_packets))
    drained = session.drain()
    check("capture drains queued packets", len(drained) == len(sample_packets),
          f"(got {len(drained)})")
    check("packets arrive in capture order",
          [bytes(p) for p in drained] == [bytes(p) for p in sample_packets])
    check("packet_count tracks drained", session.packet_count == len(sample_packets),
          f"(got {session.packet_count})")
    check("second drain returns nothing new", session.drain() == [])
    check("alive while running", session.is_alive())
    check("no spurious death", not session.died_unexpectedly())
    session.stop()
    check("stopped session is not alive", not session.is_alive())
    session.stop()  # must not raise
    check("stop is idempotent", True)
    check("clean stop is not an unexpected death", not session.died_unexpectedly())

    # Dissection of live packets goes through the same code path as file loads.
    live = [dissect_packet(p, i, float(drained[0].time))
            for i, p in enumerate(drained, start=1)]
    check("live dissection matches file dissection",
          [(r.protocol, r.info) for r in live] == [(r.protocol, r.info) for r in records[:10]])
    check("live timestamps are relative", live[0].time == 0.0, f"(got {live[0].time})")

    # Queue plumbing must tolerate the sniffer thread appending during a drain.
    concurrent = CaptureSession("fake0", socket_factory=lambda **kw: FakeBpfSocket([]))
    stop_flag = threading.Event()

    def producer():
        while not stop_flag.is_set():
            concurrent._enqueue(sample_packets[0])

    thread = threading.Thread(target=producer, daemon=True)
    thread.start()
    total = 0
    for _ in range(50):
        total += len(concurrent.drain())
    stop_flag.set()
    thread.join(timeout=2)
    total += len(concurrent.drain())
    check("concurrent enqueue/drain is safe", total > 0, f"(drained {total})")

    print("== capture error handling ==")

    def raising_factory(message):
        def factory(**kwargs):
            raise OSError(message)
        return factory

    perm_msg = "Permission denied: could not open /dev/bpf0. Make sure to be running Scapy as root ! (sudo)"
    try:
        CaptureSession("en0", socket_factory=raising_factory(perm_msg)).start()
        check("permission error raises CaptureError", False)
    except CaptureError as exc:
        check("permission error raises CaptureError", True)
        check("permission_denied flag set", exc.permission_denied)

    try:
        CaptureSession("en0", bpf_filter="tcp porttt 80",
                       socket_factory=raising_factory(
                           "Failed to compile filter expression tcp porttt 80")).start()
        check("bad BPF filter raises CaptureError", False)
    except CaptureError as exc:
        check("bad BPF filter raises CaptureError", True)
        check("bad filter is not flagged as permission problem",
              not exc.permission_denied)

    check("wrap_socket_error detects permission text",
          wrap_socket_error(OSError(perm_msg)).permission_denied)
    check("wrap_socket_error leaves other errors unflagged",
          not wrap_socket_error(OSError("no such device en99")).permission_denied)

    dying = CaptureSession(
        "fake0",
        socket_factory=lambda **kw: FakeBpfSocket(sample_packets, fail_after=3),
    )
    dying.start()
    check("mid-capture death detected", wait_until(dying.died_unexpectedly),
          f"(alive={dying.is_alive()})")
    survived = dying.drain()
    check("packets before the failure survive", len(survived) == 3,
          f"(got {len(survived)})")
    check("death reason surfaced", dying.error is not None
          and "went away" in str(dying.error), f"(got {dying.error})")
    dying.stop()

    # Only warnings from the sniffer thread describe the capture; a warning
    # logged elsewhere (e.g. dissection on the GUI thread) must not be
    # reported as the reason the capture died.
    noisy = CaptureSession("fake0", socket_factory=lambda **kw: FakeBpfSocket([]))
    noisy.start()
    logging.getLogger("scapy.runtime").warning("unrelated warning from another thread")
    check("unrelated warnings are not treated as capture errors",
          noisy.error is None, f"(got {noisy.error})")
    noisy.stop()

    reused = CaptureSession("fake0", socket_factory=lambda **kw: FakeBpfSocket([]))
    reused.start()
    reused.stop()
    try:
        reused.start()
        check("stopped session cannot be restarted", False)
    except CaptureError:
        check("stopped session cannot be restarted", True)

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s): {failures}")
        return 1
    print("ALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
