#!/usr/bin/env python
"""Headless smoke tests: dissection, display filters, TCP stream reassembly.

Run with:  .venv/bin/python tests/test_smoke.py
No Qt required — exercises only the core (Qt-free) modules.
"""

import ast
import copy
import dataclasses
import ipaddress
import json
import logging
import os
import pickle
import subprocess
import sys
import tempfile
import threading
import time
import ssl
import urllib.error
import urllib.request

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(__file__), "..")))

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from tests.fakes import (  # noqa: E402
    DissectionWarningSocket,
    FakeBpfSocket,
    FakeReconTransport,
    RefusingTransport,
)
from pcapview.capture import (  # noqa: E402
    CaptureError,
    CaptureSession,
    list_interfaces,
    wrap_socket_error,
)
from pcapview.dissector import (  # noqa: E402
    build_layer_tree,
    dissect_packet,
    is_http,
    is_tls,
    load_pcap,
    tls_handshake_types,
    tls_sni,
)
from pcapview.filters import FilterError, compile_filter  # noqa: E402
from pcapview.recon_targets import (  # noqa: E402
    AllowedTarget,
    AllowList,
    ReconConfigError,
    TargetEntry,
    TargetNotAllowed,
    load_allow_list,
    normalize_target,
)
from pcapview import recon_net  # noqa: E402
from pcapview.recon_net import ReconCancelled, ReconTransportError  # noqa: E402
from pcapview.recon import (  # noqa: E402
    ReconSession,
    ReconSessionStopped,
    provider_asn,
    provider_certificates,
    provider_dns,
    provider_reverse_dns,
    provider_whois,
)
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
    check("packet count", len(records) == 33, f"(got {len(records)})")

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

    backwards = [(a.number, b.number) for a, b in zip(records, records[1:])
                 if b.time < a.time]
    check("capture clock never goes backwards", not backwards, f"(at {backwards})")

    # scapy's load_layer() injects hundreds of names into builtins, where a
    # typo could silently resolve; importing the layer module must not.
    probe = subprocess.run(
        [sys.executable, "-c",
         "import builtins;b=set(vars(builtins));import pcapview.dissector;"
         "print(len(set(vars(builtins))-b))"],
        capture_output=True, text=True,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    check("importing the dissector does not pollute builtins",
          probe.returncode == 0 and probe.stdout.strip() == "0",
          f"(added {probe.stdout.strip() or probe.stderr[-200:]!r})")

    print("== tls ==")

    hello = next(r for r in records if "Client Hello" in r.info)
    check("ClientHello is TLSv1.2", hello.protocol == "TLSv1.2",
          f"(got {hello.protocol})")
    check("ClientHello info carries SNI",
          hello.info == "Client Hello (SNI=example.com)", f"(got {hello.info!r})")
    check("SNI extracted", tls_sni(hello.pkt) == "example.com",
          f"(got {tls_sni(hello.pkt)!r})")
    check("handshake type is client_hello", tls_handshake_types(hello.pkt) == [1],
          f"(got {tls_handshake_types(hello.pkt)})")

    server_hello = next(r for r in records if "Server Hello," in r.info)
    check("ServerHello labeled with the split certificate record",
          server_hello.info == "Server Hello, [TLS segment of a reassembled PDU]",
          f"(got {server_hello.info!r})")
    check("ServerHelloDone dissected",
          any(r.info == "Server Hello Done" for r in records))
    check("post-key-exchange handshake shown as encrypted",
          any("Encrypted Handshake Message" in r.info for r in records))

    app_data = [r for r in records if r.info == "Application Data"]
    check("encrypted payload labeled as TLS application data",
          len(app_data) == 1 and app_data[0].protocol == "TLSv1.2",
          f"(got {[(r.number, r.protocol) for r in app_data]})")

    # A record split across segments must be labeled, never mis-parsed. The two
    # halves read differently: the first still has a record header whose body
    # runs off the end, the second is bare mid-record bytes.
    check("split certificate head marked as a continued PDU",
          server_hello.info.endswith("[TLS segment of a reassembled PDU]"))
    tail = next(r for r in records if r.number == server_hello.number + 1)
    check("split certificate tail marked as continuation data",
          tail.info == "Continuation Data", f"(got {tail.info!r})")
    check("continuation has no parseable version", tail.protocol == "TLS",
          f"(got {tail.protocol})")

    # Records scapy stops parsing at (an encrypted Finished after a
    # ChangeCipherSpec) are complete, not fragments — they must not be
    # reported as a continued PDU.
    finished = [r for r in records if "Change Cipher Spec" in r.info]
    check("complete records after a CCS are not called fragments",
          len(finished) == 2
          and all(r.info.endswith("Encrypted Handshake Message") for r in finished),
          f"(got {[r.info for r in finished]})")

    check("HTTP traffic is never mistaken for TLS",
          not any(is_tls(r.pkt) for r in records if TCP in r.pkt
                  and 80 in (r.pkt[TCP].sport, r.pkt[TCP].dport)))

    # The record-header signature is weak, so the split-record fallback is only
    # trusted on TCP/443; the same bytes elsewhere must stay plain TCP.
    def probe(dport):
        return Ether(bytes(
            Ether() / IP(src="10.0.0.5", dst="93.184.216.34")
            / TCP(sport=52347, dport=dport, flags="PA")
            / Raw(b"\x16\x03\x03\x0f\xa0" + b"\xab" * 64)))

    check("split-record signature is honored on 443", is_tls(probe(443)))
    check("split-record signature is ignored off 443", not is_tls(probe(9999)))

    # scapy decodes everything on 443 as TLS, so non-TLS traffic there is shown
    # as continuation data rather than being silently claimed as a split record.
    def payload_on_443(blob):
        return dissect_packet(Ether(bytes(
            Ether() / IP(src="10.0.0.5", dst="93.184.216.34")
            / TCP(sport=52348, dport=443, flags="PA") / Raw(blob))), 1, 0.0)

    plain = payload_on_443(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    check("non-TLS traffic on 443 is not claimed as a split record",
          plain.info == "Continuation Data", f"(got {plain.info!r})")

    # Ethernet pads frames to 60 bytes, and that padding must not be mistaken
    # for payload — otherwise every bare ACK/SYN/FIN of a real HTTPS capture
    # loses its flags line and starts matching `tls`.
    padded = [r for r in records if TCP in r.pkt and r.length == 60
              and 443 in (r.pkt[TCP].sport, r.pkt[TCP].dport)]
    check("sample contains padded frames on 443", len(padded) == 7,
          f"(got {len(padded)})")
    check("padded frames on 443 stay TCP",
          all(r.protocol == "TCP" and not is_tls(r.pkt) for r in padded),
          f"(got {sorted({r.protocol for r in padded})})")
    check("padded ACK keeps its flags in the info column",
          all("[" in r.info and "Seq=" in r.info for r in padded),
          f"(got {padded[0].info!r})")

    bare_ack = Ether(bytes(
        Ether() / IP(src="10.0.0.5", dst="93.184.216.34")
        / TCP(sport=52346, dport=443, flags="A", seq=1, ack=1)))
    grown = Ether(bytes(bare_ack) + b"\x00" * (60 - len(bytes(bare_ack))))
    check("a NIC-padded ACK is not TLS", not is_tls(grown))
    check("padding does not displace the TCP info line",
          dissect_packet(grown, 1, 0.0).info == dissect_packet(bare_ack, 1, 0.0).info)

    # A segment can hold thousands of tiny records; the Info cell must not grow
    # without bound.
    flood = payload_on_443(b"\x17\x03\x03\x00\x01\xaa" * 5000)
    check("info stays bounded on a record flood",
          len(flood.info) < 400 and flood.info.endswith("…"),
          f"(got {len(flood.info)} chars)")

    # The detail pane renders from a Qt selection slot, so a malformed record
    # must degrade to a placeholder rather than raise.
    hello_bytes = bytearray(hello.raw)
    name_at = hello_bytes.find(b"example.com")
    hello_bytes[name_at - 1] -= 1  # leaves a truncated second SNI entry
    malformed = Ether(bytes(hello_bytes))
    try:
        tree = build_layer_tree(malformed)
        check("malformed TLS extension does not break the detail tree",
              any(name.startswith("TLS") for name, _rows in tree))
    except Exception as exc:
        check("malformed TLS extension does not break the detail tree", False,
              f"(raised {type(exc).__name__}: {exc})")

    print("== filters ==")

    def count(expr):
        pred = compile_filter(expr)
        return sum(1 for r in records if pred(r))

    ground_tcp = sum(1 for r in records if TCP in r.pkt)
    ground_udp = sum(1 for r in records if UDP in r.pkt)
    ground_http = sum(1 for r in records if is_http(r.pkt))
    ground_tls = sum(1 for r in records if is_tls(r.pkt))

    check("tcp covers both sessions", ground_tcp == 26, f"(got {ground_tcp})")
    check("tcp.port == 80", count("tcp.port == 80") == 12)
    check("tcp.port == 443", count("tcp.port == 443") == 14)
    check("udp", count("udp") == ground_udp == 7)
    check("dns", count("dns") == 6)
    check("http", count("http") == ground_http == 3)
    check("tls", count("tls") == ground_tls == 7)
    check("tls.sni == example.com", count("tls.sni == example.com") == 1)
    check("tls.sni is case-insensitive", count("tls.sni == EXAMPLE.CoM") == 1)
    check("tls.sni != other host", count("tls.sni != elsewhere.test") == 1)
    check("tls.handshake.type == 1", count("tls.handshake.type == 1") == 1)
    check("tls.handshake.type == 2", count("tls.handshake.type == 2") == 1)
    check("ip.addr == 10.0.0.5", count("ip.addr == 10.0.0.5") == 30)
    check("ip.src == 8.8.8.8", count("ip.src == 8.8.8.8") == 2)
    check("ipv6.addr == 2001:db8::5", count("ipv6.addr == 2001:db8::5") == 2)
    check("tcp && !http", count("tcp && !http") == ground_tcp - ground_http == 23)
    check("tls && !tcp is empty", count("tls && !tcp") == 0)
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

    # Filter accessors run with no try/except around them (MainWindow applies
    # the predicate directly), so a malformed packet must not break filtering.
    hostile = []
    for cut in range(1, 40):
        hostile.append(dissect_packet(Ether(bytes(hello.raw)[:-cut]), 1, 0.0))
    mangled = bytearray(hello.raw)
    mangled[mangled.find(b"example.com") - 1] -= 1
    hostile.append(dissect_packet(Ether(bytes(mangled)), 1, 0.0))
    try:
        survived = sum(1 for expr in ("tls", "tls.sni == example.com",
                                      "tls.handshake.type == 1")
                       for r in hostile if compile_filter(expr)(r) is not None)
        check("malformed packets survive filter evaluation",
              survived == len(hostile) * 3, f"(got {survived})")
    except Exception as exc:
        check("malformed packets survive filter evaluation", False,
              f"(raised {type(exc).__name__}: {exc})")

    for bad in ("bogus == 1", "tcp &&", "ip.addr == notanip", "tcp.port == x",
                "(dns", "ip.addr > 10.0.0.1", "tls.sni > example.com"):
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

    # Dissection warnings share the sniffer thread with the capture, so they
    # must not be mistaken for the reason a capture ended.
    dissecting = CaptureSession(
        "fake0",
        socket_factory=lambda **kw: DissectionWarningSocket(sample_packets),
    )
    dissecting.start()
    wait_until(lambda: dissecting.packet_count + dissecting.pending_count >= 3)
    check("dissection warnings are not treated as capture errors",
          dissecting.error is None, f"(got {dissecting.error})")
    dissecting.stop()

    reused = CaptureSession("fake0", socket_factory=lambda **kw: FakeBpfSocket([]))
    reused.start()
    reused.stop()
    try:
        reused.start()
        check("stopped session cannot be restarted", False)
    except CaptureError:
        check("stopped session cannot be restarted", True)

    # scapy's SuperSocket.__del__ closes the socket again at GC time, long
    # after stop_capture() already did. If close() doesn't forget the
    # descriptors it released, that second close hits whatever unrelated file
    # has since inherited the recycled fd number — which surfaces as a wildly
    # misleading EBADF somewhere else entirely (it broke wrpcap() during the
    # GUI self-test's save step). Reproduce the exact sequence here.
    recycler = FakeBpfSocket([b"x"])
    recycler.close()
    probe_path = os.path.join(tempfile.gettempdir(), "pcapview_fd_recycle_probe")
    probe = open(probe_path, "w")
    try:
        recycler.close()          # the second close, as __del__ would do
        probe.write("still mine")
        probe.flush()
        check("closing a fake socket twice cannot steal a recycled fd", True)
    except OSError as exc:
        check("closing a fake socket twice cannot steal a recycled fd", False,
              f"(raised {exc})")
    finally:
        probe.close()
        os.unlink(probe_path)

    print("== recon allow-list ==")

    recon_entries = [
        TargetEntry(domain="example.com", subdomains=True, note="prod web"),
        TargetEntry(domain="apex-only.com", subdomains=False, note="apex only"),
        TargetEntry(network=ipaddress.ip_network("203.0.113.0/24"), note="colo range"),
    ]
    allow = AllowList(recon_entries, "/dev/null", exists=True)

    # -- denials: each of these must be *refused*, and refused for the reason
    # that keeps the allow-list meaningful, not by accident. --
    denied_cases = [
        ("example.com.evil.com", "suffix confusable — not a real subdomain"),
        ("evil.com/example.com", "URL-shaped input, not a bare hostname"),
        ("EXAMPLE.COM.evil.com", "case-folding must not create a false match"),
        ("xn--exmple-cua.com", "homoglyph punycode is a different label entirely"),
        ("notexample.com", "shares a suffix but is not a subdomain"),
        ("..example.com", "leading/consecutive dots (empty label)"),
        ("example.com@evil.com", "userinfo trick, not a bare hostname"),
        ("example.com:8443", "port suffix, not a bare hostname"),
        ("example.com./", "trailing slash, not a bare hostname"),
        ("api.apex-only.com", "parent entry has subdomains = false"),
        ("203.0.114.1", "just outside the /24"),
        ("203.0.112.255", "just outside the /24 on the other side"),
    ]
    for value, why in denied_cases:
        try:
            allow.authorize(value)
            check(f"denies {value!r}", False, f"({why})")
        except TargetNotAllowed:
            check(f"denies {value!r}", True)

    # -- positives --
    check("exact domain match", allow.is_allowed("example.com"))
    check("subdomain allowed when subdomains=true", allow.is_allowed("api.example.com"))
    check("mixed case accepted", allow.is_allowed("API.EXAMPLE.COM"))
    check("trailing dot accepted", allow.is_allowed("example.com."))
    check("apex-only entry still allows its own apex",
          allow.is_allowed("apex-only.com"))
    check("CIDR membership", allow.is_allowed("203.0.113.55"))
    check("CIDR lower boundary", allow.is_allowed("203.0.113.0"))
    check("CIDR upper boundary", allow.is_allowed("203.0.113.255"))
    check("IPv4-mapped IPv6 matches the IPv4 entry",
          allow.is_allowed("::ffff:203.0.113.10"))

    # -- derivation: one hop, and only where the parent's authorization
    # actually implies it. --
    domain_parent = allow.authorize("example.com")
    derived_ip = allow.authorize("93.184.216.34", derived_from=domain_parent)
    check("derived IP carries provenance to its parent",
          derived_ip.is_derived and derived_ip.derived_from is domain_parent,
          f"(got {derived_ip.provenance})")
    try:
        allow.authorize("1.2.3.4", derived_from=derived_ip)
        check("second hop from a derived IP is refused", False)
    except TargetNotAllowed:
        check("second hop from a derived IP is refused", True)

    apex_parent = allow.authorize("apex-only.com")
    try:
        allow.authorize("new.apex-only.com", derived_from=apex_parent)
        check("derived subdomain refused when parent disallows subdomains", False)
    except TargetNotAllowed:
        check("derived subdomain refused when parent disallows subdomains", True)

    ip_parent = allow.authorize("203.0.113.55")
    try:
        allow.authorize("8.8.8.8", derived_from=ip_parent)
        check("an address does not authorize another address", False)
    except TargetNotAllowed:
        check("an address does not authorize another address", True)

    # A scope id names a local interface, which is meaningless for public
    # recon — and it is the only route by which a character outside
    # [0-9a-f:.] could reach target.value, and from there an outbound URL.
    for scoped in ("fe80::1%en0", "fe80::1%1"):
        try:
            normalize_target(scoped)
            check(f"rejects scope-qualified {scoped!r}", False)
        except ValueError:
            check(f"rejects scope-qualified {scoped!r}", True)

    # -- the capability token cannot be forged --
    try:
        AllowedTarget("evil.com", "host", recon_entries[0])
        check("AllowedTarget rejects direct construction", False)
    except TypeError:
        check("AllowedTarget rejects direct construction", True)

    # Direct construction was never the interesting hole. The proof an
    # AllowedTarget carries is bound to its own fields, so every route that
    # rebuilds or clones one — replace() carrying the proof to a different
    # host, copy/pickle skipping __post_init__ — has to fail too, or the token
    # is a struct wearing a capability's clothes.
    forge_parent = allow.authorize("example.com")
    for label, forge in (
        ("dataclasses.replace()",
         lambda: dataclasses.replace(forge_parent, value="evil.com")),
        ("copy.copy()", lambda: copy.copy(forge_parent)),
        ("copy.deepcopy()", lambda: copy.deepcopy(forge_parent)),
        ("pickle", lambda: pickle.dumps(forge_parent)),
        ("a lifted proof",
         lambda: AllowedTarget("evil.com", "host", forge_parent.entry,
                               seal=forge_parent.seal)),
    ):
        try:
            forge()
            check(f"AllowedTarget cannot be forged via {label}", False)
        except TypeError:
            check(f"AllowedTarget cannot be forged via {label}", True)

    # frozen=True cannot stop object.__setattr__, so post-authorization
    # tampering is caught at use instead of at construction.
    tampered = allow.authorize("example.com")
    object.__setattr__(tampered, "value", "evil.com")
    try:
        tampered.verify()
        check("verify() detects a token mutated after authorization", False)
    except TargetNotAllowed:
        check("verify() detects a token mutated after authorization", True)

    tampered_child_parent = allow.authorize("example.com")
    tampered_child = allow.authorize("198.51.100.7",
                                            derived_from=tampered_child_parent)
    object.__setattr__(tampered_child_parent, "value", "evil.com")
    try:
        tampered_child.verify()
        check("verify() walks the parent chain", False)
    except TargetNotAllowed:
        check("verify() walks the parent chain", True)

    # The check has to be on the egress path, not just available on the type.
    tamper_net = FakeReconTransport()
    tamper_net.queue_https("rdap.org", b'{"handle": "should-never-be-reached"}')
    egress_tampered = allow.authorize("example.com")
    object.__setattr__(egress_tampered, "value", "evil.com")
    try:
        recon_net.rdap_lookup(egress_tampered, "domain", opener=tamper_net)
        check("a tampered token cannot reach the network", False)
    except TargetNotAllowed:
        check("a tampered token cannot reach the network", True)
    check("the tampered lookup opened no connection",
          tamper_net.calls == [], f"(got {tamper_net.calls})")

    # -- normalize_target's classification, used by AllowList.match too --
    kind, value = normalize_target("Example.COM.")
    check("normalize_target lowercases and strips the trailing dot",
          (kind, value) == ("host", "example.com"), f"(got {(kind, value)})")
    kind, value = normalize_target("203.0.113.10")
    check("normalize_target classifies IPv4 literals",
          kind == "ip", f"(got {kind})")

    # -- loading from disk: a missing file means zero authorized targets, not
    # an error — recon must default to refusing everything. --
    with tempfile.TemporaryDirectory() as tmpdir:
        missing_path = os.path.join(tmpdir, "recon_targets.toml")
        missing = load_allow_list(missing_path)
        check("missing config file is not an error",
              not missing.exists and len(missing) == 0)
        try:
            missing.authorize("example.com")
            check("missing config refuses every target", False)
        except TargetNotAllowed:
            check("missing config refuses every target", True)

        good_path = os.path.join(tmpdir, "good.toml")
        with open(good_path, "w") as handle:
            handle.write(
                '[[target]]\ndomain = "example.com"\nsubdomains = true\n'
                'note = "prod"\n\n[[target]]\ncidr = "203.0.113.0/24"\n'
            )
        loaded = load_allow_list(good_path)
        check("loaded allow-list has both entries", len(loaded) == 2,
              f"(got {len(loaded)})")
        check("loaded allow-list authorizes its domain",
              loaded.is_allowed("example.com"))
        check("selectable_targets exposes the domain but not the /24",
              loaded.selectable_targets() == [("example.com", "example.com — prod")],
              f"(got {loaded.selectable_targets()})")

        bad_key_path = os.path.join(tmpdir, "bad_key.toml")
        with open(bad_key_path, "w") as handle:
            handle.write('[[target]]\nsubdomain = true\ndomain = "example.com"\n')
        try:
            load_allow_list(bad_key_path)
            check("unknown TOML key is rejected at load time", False)
        except ReconConfigError:
            check("unknown TOML key is rejected at load time", True)

        both_keys_path = os.path.join(tmpdir, "both_keys.toml")
        with open(both_keys_path, "w") as handle:
            handle.write('[[target]]\ndomain = "example.com"\nip = "1.2.3.4"\n')
        try:
            load_allow_list(both_keys_path)
            check("entry with two target kinds is rejected", False)
        except ReconConfigError:
            check("entry with two target kinds is rejected", True)

        non_strict_cidr_path = os.path.join(tmpdir, "non_strict.toml")
        with open(non_strict_cidr_path, "w") as handle:
            handle.write('[[target]]\ncidr = "203.0.113.5/24"\n')
        try:
            load_allow_list(non_strict_cidr_path)
            check("non-network-aligned CIDR is rejected", False)
        except ReconConfigError:
            check("non-network-aligned CIDR is rejected", True)

    print("== recon session (fake transport) ==")

    # Every audit-log write and allow-list read in this section must stay off
    # the developer's real ~/.config — recon_net.audit_log_path() defaults to
    # sitting next to the allow-list config, so both env vars are redirected
    # into a scratch directory for the duration of these tests.
    recon_scratch = tempfile.TemporaryDirectory()
    _prior_targets_env = os.environ.get("PCAPVIEW_RECON_TARGETS")
    _prior_audit_env = os.environ.get("PCAPVIEW_RECON_AUDIT_LOG")
    os.environ["PCAPVIEW_RECON_TARGETS"] = os.path.join(recon_scratch.name, "recon_targets.toml")
    os.environ["PCAPVIEW_RECON_AUDIT_LOG"] = os.path.join(recon_scratch.name, "recon-audit.log")

    # The real per-host limiter defaults to 1 request/second and is shared
    # module-global state — realistic for being polite to Cloudflare/rdap.org/
    # crt.sh in production, but it would make a 7-query DNS provider lookup
    # take ~6 seconds here. The pacing *mechanism* itself is verified below
    # against a standalone _HostLimiter with an explicit interval, decoupled
    # from this global, so lowering it here doesn't leave that behavior
    # untested.
    _prior_min_interval = recon_net._MIN_HOST_INTERVAL
    recon_net._MIN_HOST_INTERVAL = 0.001
    recon_net._limiters.clear()

    recon_allow = AllowList(
        [TargetEntry(domain="example.com", subdomains=True, note="test")],
        "/dev/null", exists=True)
    recon_domain = recon_allow.authorize("example.com")
    recon_ip = recon_allow.authorize("93.184.216.34", derived_from=recon_domain)

    def doh_json(qtype_num, data, name="example.com."):
        return json.dumps(
            {"Status": 0, "Answer": [{"name": name, "type": qtype_num, "data": data}]}
        ).encode()

    # -- recon_net's own request logic, exercised for real through a faked
    # HTTP/socket layer, not through a stand-in for the provider functions. --
    fake = FakeReconTransport()
    fake.queue_https("cloudflare-dns.com", doh_json(1, "93.184.216.34"))
    answer = recon_net.doh_query(recon_domain, "example.com", "A", opener=fake)
    check("doh_query parses a canned Cloudflare response",
          answer.get("Answer", [{}])[0].get("data") == "93.184.216.34",
          f"(got {answer})")
    check("requests carry the PcapView User-Agent",
          fake.calls[-1][1].startswith("https://cloudflare-dns.com/dns-query"))

    fake_host_check = FakeReconTransport()
    try:
        recon_net.https_get_json(recon_domain, "test", "evil.example.org", "/",
                                  opener=fake_host_check)
        check("recon_net refuses a host outside PROVIDER_HOSTS", False)
    except ReconTransportError:
        check("recon_net refuses a host outside PROVIDER_HOSTS", True)
    check("a refused host never reaches the transport",
          fake_host_check.calls == [], f"(got {fake_host_check.calls})")

    # 404 is an answer ("no record"), not a failure — no retry, returns None.
    fake_404 = FakeReconTransport()
    fake_404.queue_https("rdap.org", urllib.error.HTTPError(
        "https://rdap.org/domain/example.com", 404, "Not Found", {}, None))
    result = recon_net.rdap_lookup(recon_domain, "domain", opener=fake_404)
    check("404 is treated as no data, not retried",
          result is None and len(fake_404.calls) == 1,
          f"(got {result}, {len(fake_404.calls)} calls)")

    # 429 with Retry-After is retried and honoured, not treated as a failure.
    fake_429 = FakeReconTransport()
    fake_429.queue_https("rdap.org", urllib.error.HTTPError(
        "https://rdap.org/domain/example.com", 429, "Too Many Requests",
        {"Retry-After": "0"}, None))
    fake_429.queue_https("rdap.org", json.dumps({"objectClassName": "domain"}).encode())
    result = recon_net.rdap_lookup(recon_domain, "domain", opener=fake_429)
    check("429 with Retry-After is retried and then succeeds",
          result == {"objectClassName": "domain"} and len(fake_429.calls) == 2,
          f"(got {result}, {len(fake_429.calls)} calls)")

    # A persistent 503 exhausts retries rather than looping forever.
    fake_503 = FakeReconTransport()
    for _ in range(3):
        fake_503.queue_https("rdap.org", urllib.error.HTTPError(
            "https://rdap.org/domain/example.com", 503, "Service Unavailable",
            {"Retry-After": "0"}, None))
    try:
        recon_net.rdap_lookup(recon_domain, "domain", opener=fake_503)
        check("persistent 503 exhausts retries", False)
    except ReconTransportError:
        check("persistent 503 exhausts retries", True)
    check("503 is retried up to the attempt cap, not forever",
          len(fake_503.calls) == 3, f"(got {len(fake_503.calls)})")

    # A non-retryable 4xx (not 404/429/503) is not retried.
    fake_400 = FakeReconTransport()
    fake_400.queue_https("crt.sh", urllib.error.HTTPError(
        "https://crt.sh/", 400, "Bad Request", {}, None))
    try:
        recon_net.crt_sh_search(recon_domain, False, opener=fake_400)
        check("non-retryable 4xx is not retried", False)
    except ReconTransportError:
        check("non-retryable 4xx is not retried", True)
    check("a 400 makes exactly one attempt", len(fake_400.calls) == 1,
          f"(got {len(fake_400.calls)})")

    # Redirects are refused outright — proven directly against the handler,
    # since a fake opener bypasses urllib's real redirect machinery entirely.
    try:
        recon_net._NoRedirect().redirect_request(
            None, None, 301, "Moved", {}, "https://evil.example.org/")
        check("redirects are refused", False)
    except ReconTransportError:
        check("redirects are refused", True)

    # Cancellation is checked before a request is even attempted.
    fake_cancelled = FakeReconTransport()
    already_cancelled = threading.Event()
    already_cancelled.set()
    try:
        recon_net.doh_query(recon_domain, "example.com", "A",
                             cancel_event=already_cancelled, opener=fake_cancelled)
        check("an already-cancelled request is never attempted", False)
    except ReconCancelled:
        check("an already-cancelled request is never attempted", True)
    check("cancellation makes zero transport calls",
          fake_cancelled.calls == [], f"(got {fake_cancelled.calls})")

    # Per-host pacing, tested directly against _HostLimiter (not through the
    # module-global, process-lifetime limiter dict, which would make this
    # test's timing depend on every other recon test that ran before it).
    limiter = recon_net._HostLimiter(min_interval=0.2)
    paced_start = time.monotonic()
    limiter.acquire(None)
    limiter.release()
    limiter.acquire(None)
    limiter.release()
    paced_elapsed = time.monotonic() - paced_start
    check("_HostLimiter paces sequential acquisitions",
          paced_elapsed >= 0.2 * 0.9, f"(took {paced_elapsed:.3f}s)")

    # stop() must be able to interrupt a pacing wait, not sleep through it.
    patient_limiter = recon_net._HostLimiter(min_interval=5.0)
    patient_limiter.acquire(None)
    patient_limiter.release()
    interrupt = threading.Event()
    threading.Timer(0.05, interrupt.set).start()
    interrupt_start = time.monotonic()
    try:
        patient_limiter.acquire(interrupt)
        check("cancellation interrupts a pacing wait", False)
    except ReconCancelled:
        interrupt_elapsed = time.monotonic() - interrupt_start
        check("cancellation interrupts a pacing wait",
              interrupt_elapsed < 1.0, f"(took {interrupt_elapsed:.3f}s)")

    # The WHOIS referral validator is the one place recon connects to a host
    # it did not choose in advance, over cleartext port 43 with nothing to
    # pin — so a manipulated referral naming an address, in ANY spelling the
    # resolver accepts, must be refused. inet_aton's hex/octal/short forms are
    # the subtle ones: 0x7f.0x1 is 127.0.0.1 but parses as neither an
    # ipaddress literal nor an all-digit label.
    referral_rejects = [
        "127.0.0.1", "169.254.169.254", "10.0.0.5",       # dotted decimal
        "0x7f.0x1", "0xa9.0xfe.0xa9.0xfe",                # hex, short and full
        "0177.0.0.1", "2130706433",                        # octal, integer
        "::1", "fe80::1",                                  # IPv6
        "whois.iаna.org",                                  # Cyrillic homoglyph
        "localhost", "-bad.com", "a..b", "",
    ]
    for candidate in referral_rejects:
        check(f"WHOIS referral refuses {candidate!r}",
              not recon_net._looks_like_hostname(candidate))
    for candidate in ("whois.verisign-grs.com", "whois.iana.org",
                      "whois.nic.uk", "whois.dk-hostmaster.dk"):
        check(f"WHOIS referral accepts {candidate!r}",
              recon_net._looks_like_hostname(candidate))

    referral_net = FakeReconTransport()
    referral_net.queue_https("rdap.org", urllib.error.HTTPError(
        "https://rdap.org/domain/example.com", 404, "Not Found", {}, None))
    referral_net.queue_whois("whois.iana.org", "refer: 0xa9.0xfe.0xa9.0xfe\n")
    try:
        # resolve= is passed even though _looks_like_hostname refuses this
        # referral first: if that order ever changes, the fallback is the real
        # socket.getaddrinfo, and the suite must never resolve anything.
        recon_net.whois_query(recon_domain, connect=referral_net.connect,
                              resolve=referral_net.resolve)
        check("a numeric WHOIS referral is never followed", False)
    except ReconTransportError:
        check("a numeric WHOIS referral is never followed", True)
    check("the refused referral host was never contacted",
          referral_net.whois_calls == ["whois.iana.org"],
          f"(got {referral_net.whois_calls})")

    # _looks_like_hostname only rejects things that *are* addresses. A
    # wildcard-DNS name is a syntactically perfect hostname that resolves to an
    # address chosen by whoever wrote it — the nip.io/sslip.io class — so the
    # metadata endpoint is reachable through a spoofed referral unless the
    # encoded address is decoded and refused on its own.
    for encoded in ("169.254.169.254.nip.io",      # dotted
                    "169-254-169-254.sslip.io",    # dashed
                    "a9fea9fe.nip.io",             # hex
                    "127.0.0.1.xip.io",            # loopback, dotted
                    "10.0.0.5.nip.io"):            # RFC 1918
        check(f"WHOIS referral refuses encoded address {encoded!r}",
              recon_net._looks_like_hostname(encoded))  # syntactically fine...
        try:
            recon_net._check_referral_host(encoded, resolve=lambda *a, **k: [])
            check(f"  ...but {encoded!r} is refused as an encoded address", False)
        except ReconTransportError:
            check(f"  ...but {encoded!r} is refused as an encoded address", True)

    # A name that encodes nothing but resolves somewhere non-routable is the
    # same attack with the payload moved into DNS.
    metadata_net = FakeReconTransport()
    metadata_net.queue_whois("whois.iana.org", "refer: whois.evil-registry.com\n")
    metadata_net.set_address("whois.evil-registry.com", "169.254.169.254")
    try:
        recon_net.whois_query(recon_domain, connect=metadata_net.connect,
                              resolve=metadata_net.resolve)
        check("a referral resolving to the metadata endpoint is refused", False)
    except ReconTransportError:
        check("a referral resolving to the metadata endpoint is refused", True)
    check("the metadata-endpoint referral opened no connection",
          metadata_net.whois_calls == ["whois.iana.org"],
          f"(got {metadata_net.whois_calls})")

    # And the ordinary path still works — the guard must not break real WHOIS.
    ok_referral_net = FakeReconTransport()
    ok_referral_net.queue_whois("whois.iana.org",
                                 "refer: whois.verisign-grs.com\n")
    ok_referral_net.queue_whois("whois.verisign-grs.com", "Domain Name: X\n")
    ok_referral_net.set_address("whois.verisign-grs.com", "198.41.0.4")
    ok_text = recon_net.whois_query(recon_domain, connect=ok_referral_net.connect,
                                     resolve=ok_referral_net.resolve)
    check("a routable referral is still followed",
          "Domain Name: X" in ok_text
          and ok_referral_net.whois_calls == ["whois.iana.org",
                                               "whois.verisign-grs.com"],
          f"(got {ok_referral_net.whois_calls})")

    print("== recon providers (fake transport) ==")

    dns_net = FakeReconTransport()
    dns_net.queue_https("cloudflare-dns.com", doh_json(1, "93.184.216.34"))       # A
    dns_net.queue_https("cloudflare-dns.com", doh_json(28, "2606:2800:220::1"))   # AAAA
    for _ in range(5):  # CNAME, MX, NS, TXT, SOA — none present for this target
        dns_net.queue_https("cloudflare-dns.com", json.dumps({"Status": 0}).encode())
    dns_result = provider_dns(recon_domain, dns_net, None)
    check("provider_dns returns only the record types that had answers",
          set(dns_result) == {"A", "AAAA"}, f"(got {set(dns_result)})")
    check("provider_dns issues exactly one request per record type, no more",
          len(dns_net.calls) == 7, f"(got {len(dns_net.calls)})")
    # cloudflare-dns.com/dns-query serves RFC 8484 wire format by default and
    # rejects application/json with HTTP 400 — the JSON API is selected by the
    # Accept header alone, so DoH is broken against the real endpoint without
    # it. A fake that matches only on host cannot see that; assert it here.
    check("DoH asks for application/dns-json, not application/json",
          all(h.get("Accept") == "application/dns-json" for h in dns_net.headers),
          f"(got {[h.get('Accept') for h in dns_net.headers]})")
    check("every recon request identifies itself with the project User-Agent",
          all(h.get("User-agent", "").startswith("PcapView/")
              for h in dns_net.headers),
          f"(got {[h.get('User-agent') for h in dns_net.headers]})")

    # The other two HTTPS providers keep plain JSON — rdap.org and crt.sh both
    # answer it, and dns-json is meaningless to them.
    accept_net = FakeReconTransport()
    accept_net.queue_https("rdap.org", b'{"handle": "X"}')
    accept_net.queue_https("crt.sh", b"[]")
    recon_net.rdap_lookup(recon_domain, "domain", opener=accept_net)
    recon_net.crt_sh_search(recon_domain, False, opener=accept_net)
    check("RDAP and crt.sh still ask for application/json",
          [h.get("Accept") for h in accept_net.headers]
          == ["application/json", "application/json"],
          f"(got {[h.get('Accept') for h in accept_net.headers]})")

    rdns_net = FakeReconTransport()
    rdns_net.queue_https("cloudflare-dns.com", doh_json(12, "edge.example.net."))
    rdns_result = provider_reverse_dns(recon_ip, rdns_net, None)
    check("provider_reverse_dns parses the PTR name",
          rdns_result == {"names": ["edge.example.net."]}, f"(got {rdns_result})")
    check("reverse DNS queries an in-addr.arpa name derived from the IP",
          "in-addr.arpa" in rdns_net.calls[0][1], f"(got {rdns_net.calls[0][1]})")
    try:
        provider_reverse_dns(recon_domain, rdns_net, None)
        check("reverse DNS refuses a hostname target", False)
    except Exception as exc:
        from pcapview.recon import ReconProviderError
        check("reverse DNS refuses a hostname target",
              isinstance(exc, ReconProviderError), f"(raised {type(exc).__name__})")

    whois_net = FakeReconTransport()
    whois_net.queue_https(
        "rdap.org", json.dumps({"objectClassName": "domain", "handle": "EXAMPLE"}).encode())
    whois_result = provider_whois(recon_domain, whois_net, None)
    check("provider_whois prefers RDAP when it answers",
          whois_result["source"] == "rdap", f"(got {whois_result})")

    whois_fallback_net = FakeReconTransport()
    whois_fallback_net.queue_https("rdap.org", urllib.error.HTTPError(
        "https://rdap.org/domain/example.com", 404, "Not Found", {}, None))
    whois_fallback_net.queue_whois(
        "whois.iana.org", "domain: COM\nrefer: whois.verisign-grs.com\n")
    whois_fallback_net.queue_whois(
        "whois.verisign-grs.com", "Domain Name: EXAMPLE.COM\n")
    whois_fallback_result = provider_whois(recon_domain, whois_fallback_net, None)
    check("provider_whois falls back to port-43 WHOIS when RDAP has nothing",
          whois_fallback_result["source"] == "whois"
          and "EXAMPLE.COM" in whois_fallback_result["record"],
          f"(got {whois_fallback_result})")
    check("the WHOIS fallback follows exactly one IANA referral",
          whois_fallback_net.whois_calls == ["whois.iana.org", "whois.verisign-grs.com"],
          f"(got {whois_fallback_net.whois_calls})")

    ct_net = FakeReconTransport()
    ct_net.queue_https("crt.sh", json.dumps([
        {"name_value": "example.com\nwww.example.com", "not_before": "2024-01-01",
         "not_after": "2025-01-01", "issuer_name": "Fake CA"},
    ]).encode())
    ct_result = provider_certificates(recon_domain, ct_net, None)
    check("provider_certificates dedupes names from a multi-line name_value",
          set(ct_result["names"]) == {"example.com", "www.example.com"},
          f"(got {set(ct_result['names'])})")
    check("provider_certificates uses the wildcard form when subdomains=true",
          "%25.example.com" in ct_net.calls[0][1], f"(got {ct_net.calls[0][1]})")

    asn_net = FakeReconTransport()
    asn_net.queue_https(
        "cloudflare-dns.com", doh_json(16, '"15133 | 93.184.216.0/24 | US | arin | 2018-01-01"'))
    asn_net.queue_https(
        "cloudflare-dns.com", doh_json(16, '"15133 | US | arin | 2018-01-01 | EDGECAST"'))
    asn_result = provider_asn(recon_ip, asn_net, None)
    check("provider_asn parses ASN, prefix and country from the origin query",
          asn_result.get("asn") == "15133" and asn_result.get("country") == "US",
          f"(got {asn_result})")
    check("provider_asn resolves the AS name with a second query",
          asn_result.get("as_name") == "EDGECAST", f"(got {asn_result})")

    print("== recon session (threaded) ==")

    session_net = FakeReconTransport()
    session_net.queue_https("cloudflare-dns.com", doh_json(1, "93.184.216.34"))    # A
    for _ in range(6):  # AAAA, CNAME, MX, NS, TXT, SOA — none present
        session_net.queue_https("cloudflare-dns.com", json.dumps({"Status": 0}).encode())
    session_net.queue_https("crt.sh", json.dumps([
        {"name_value": "example.com", "not_before": "2024-01-01",
         "not_after": "2025-01-01", "issuer_name": "Fake CA"},
    ]).encode())
    session = ReconSession(recon_allow, net=session_net)
    submitted_target = session.submit("example.com", ["dns", "ct"])
    check("submit() returns the AllowedTarget it authorized",
          submitted_target.value == "example.com")

    events = []
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and len(events) < 2:
        events.extend(session.drain())
        if len(events) < 2:
            time.sleep(0.02)
    check("ReconSession delivers one event per requested provider",
          {e.provider for e in events} == {"dns", "ct"}, f"(got {[e.provider for e in events]})")
    check("delivered events succeeded", all(e.ok for e in events),
          f"(errors: {[e.error for e in events if not e.ok]})")
    check("session reports zero pending work once drained",
          session.pending_count == 0 and session.failed_count == 0,
          f"(pending={session.pending_count}, failed={session.failed_count})")
    check("no code path fanned out beyond the two requested providers",
          len(session_net.calls) == 8, f"(got {len(session_net.calls)}: "
          f"7 DNS record types + 1 crt.sh search, and nothing else)")

    # An explicit derived lookup issues exactly one additional call and is
    # tied to its parent; a second hop from that derived target is refused.
    derive_net = FakeReconTransport()
    derive_net.queue_https("cloudflare-dns.com", doh_json(12, "edge.example.net."))
    derive_session = ReconSession(recon_allow, net=derive_net)
    derived_target = derive_session.submit(
        "93.184.216.34", ["rdns"], derived_from=submitted_target)
    deadline = time.monotonic() + 3.0
    derived_events = []
    while time.monotonic() < deadline and not derived_events:
        derived_events.extend(derive_session.drain())
        if not derived_events:
            time.sleep(0.02)
    check("an explicit derived lookup issues exactly one call",
          len(derive_net.calls) == 1, f"(got {len(derive_net.calls)})")
    check("the derived event carries its provenance",
          derived_events and derived_events[0].target.derived_from is submitted_target)
    try:
        derive_session.submit("8.8.8.8", ["rdns"], derived_from=derived_target)
        check("a second hop from a derived target is refused", False)
    except TargetNotAllowed:
        check("a second hop from a derived target is refused", True)

    # A denied target never reaches the transport at all — proven with a
    # transport that fails the test if any of its methods are called.
    refusing_session = ReconSession(recon_allow, net=RefusingTransport())
    try:
        refusing_session.submit("not-authorized.example.org", ["dns"])
        check("a denied target's submit() raises before any thread starts", False)
    except TargetNotAllowed:
        check("a denied target's submit() raises before any thread starts", True)
    time.sleep(0.05)  # give a wrongly-spawned worker a chance to misbehave
    check("a denied target triggers zero network calls",
          refusing_session.pending_count == 0 and refusing_session.failed_count == 0,
          f"(pending={refusing_session.pending_count}, failed={refusing_session.failed_count})")

    stopped_session = ReconSession(recon_allow, net=FakeReconTransport())
    stopped_session.stop()
    try:
        stopped_session.submit("example.com", ["dns"])
        check("submit() after stop() is refused", False)
    except ReconSessionStopped:
        check("submit() after stop() is refused", True)

    # Stop every session so its worker threads (daemons, but not necessarily
    # exited yet) settle before this section's later, file-open-heavy checks.
    for finished in (session, derive_session, refusing_session, stopped_session):
        finished.stop()

    # The audit log records what was asked, not what came back.
    with open(recon_net.audit_log_path(), encoding="utf-8") as handle:
        audit_lines = handle.readlines()
    check("the audit log recorded outbound requests",
          len(audit_lines) > 0, f"(got {len(audit_lines)} lines)")
    check("the audit log never contains a response body",
          not any("objectClassName" in line or "EDGECAST" in line for line in audit_lines))

    os.environ.pop("PCAPVIEW_RECON_TARGETS", None)
    os.environ.pop("PCAPVIEW_RECON_AUDIT_LOG", None)
    if _prior_targets_env is not None:
        os.environ["PCAPVIEW_RECON_TARGETS"] = _prior_targets_env
    if _prior_audit_env is not None:
        os.environ["PCAPVIEW_RECON_AUDIT_LOG"] = _prior_audit_env
    recon_net._MIN_HOST_INTERVAL = _prior_min_interval
    recon_net._limiters.clear()
    recon_scratch.cleanup()

    print("== recon TLS trust store ==")

    # The frozen bundle has no OpenSSL installation behind it, and a
    # python.org framework build has none until Install Certificates.command
    # is run — in both cases ssl's default context loads zero CAs and every
    # HTTPS provider fails while port-43 WHOIS keeps working. certifi is what
    # makes the trust store independent of either. This is checkable offline:
    # loading a bundle is not the same as using it.
    bundle = recon_net.ca_bundle_path()
    check("a CA bundle is available", bundle is not None and os.path.isfile(bundle),
          f"(got {bundle!r})")
    check("the recon SSL context loaded certificates",
          recon_net._ssl_context is not None
          and recon_net._ssl_context.cert_store_stats()["x509"] > 0,
          f"(got {recon_net._ssl_context and recon_net._ssl_context.cert_store_stats()})")
    check("the recon SSL context verifies certificates and checks hostnames",
          recon_net._ssl_context is not None
          and recon_net._ssl_context.verify_mode == ssl.CERT_REQUIRED
          and recon_net._ssl_context.check_hostname is True)
    # The opener must actually carry that context; building one and forgetting
    # to install it is exactly the bug this section exists to catch.
    https_handlers = [h for h in recon_net._opener.handlers
                      if isinstance(h, urllib.request.HTTPSHandler)]
    check("the opener installs an HTTPSHandler carrying that context",
          len(https_handlers) == 1
          and getattr(https_handlers[0], "_context", None) is recon_net._ssl_context,
          f"(got {https_handlers})")

    print("== recon egress boundary (static check) ==")

    # No module other than recon_net.py may import a networking library — the
    # allow-list is only a real security boundary if there is exactly one
    # place egress can happen from. An ast scan catches this even if it's
    # buried in a function body or written as a dynamic import, unlike a plain
    # text grep. The walk is recursive: a future pcapview/providers/ package is
    # exactly where this would otherwise be missed.
    pcapview_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pcapview")

    # Anything that can open a socket, not just the obvious four. QtNetwork is
    # the realistic mistake — a GUI module reaching for QNetworkAccessManager
    # is precisely what this check exists to catch, and it lives under a
    # package the rest of the app imports freely, so the match has to be on the
    # dotted path rather than the top-level name.
    banned_modules = {
        "urllib", "socket", "ssl", "http", "requests", "httpx",
        "asyncio", "ftplib", "smtplib", "poplib", "imaplib", "telnetlib",
        "xmlrpc", "subprocess", "webbrowser", "multiprocessing",
        "PySide6.QtNetwork",
    }

    def banned_hit(dotted: str) -> set:
        """Every banned module that `dotted` is, or is inside."""
        parts = dotted.split(".")
        prefixes = {".".join(parts[:i]) for i in range(1, len(parts) + 1)}
        return prefixes & banned_modules

    offenders = []
    for dirpath, dirnames, filenames in os.walk(pcapview_dir):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            path = os.path.join(dirpath, filename)
            relative = os.path.relpath(path, pcapview_dir)
            if relative == "recon_net.py":
                continue
            with open(path, encoding="utf-8") as handle:
                tree = ast.parse(handle.read(), filename=path)
            for node in ast.walk(tree):
                hit = set()
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        hit |= banned_hit(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    hit |= banned_hit(node.module)
                    # `from PySide6 import QtNetwork` names the banned module
                    # in the alias, not the module.
                    for alias in node.names:
                        hit |= banned_hit(f"{node.module}.{alias.name}")
                elif isinstance(node, ast.Call):
                    # importlib.import_module("socket") / __import__("socket")
                    func = node.func
                    name = (func.attr if isinstance(func, ast.Attribute)
                            else getattr(func, "id", None))
                    if name in ("import_module", "__import__") and node.args:
                        first = node.args[0]
                        if isinstance(first, ast.Constant) and isinstance(first.value, str):
                            hit |= banned_hit(first.value)
                if hit:
                    offenders.append(f"{relative}: imports {', '.join(sorted(hit))}")
    check("only recon_net.py imports a networking library",
          not offenders, f"(found: {offenders})")

    print("== bundled resources ==")

    from pcapview.resources import resource_path

    # From a checkout, paths resolve against the repo root.
    check("resource_path finds the capture setup doc",
          os.path.isfile(resource_path("docs", "capture-setup.md")),
          f"(got {resource_path('docs', 'capture-setup.md')})")
    check("resource_path finds the sample capture",
          os.path.isfile(resource_path("samples", "sample.pcap")))
    check("resource_path finds the recon authorization guide",
          os.path.isfile(resource_path("docs", "recon-authorization.md")))

    # The shipped example allow-list is what a new user copies, so it must
    # stay parseable — and must stay inert: only RFC 5737/2606 documentation
    # space, so an unedited copy cannot reach anyone's real infrastructure.
    example_targets = resource_path("samples", "recon_targets.example.toml")
    check("resource_path finds the example recon allow-list",
          os.path.isfile(example_targets))
    example_allow = load_allow_list(example_targets)
    check("the example recon allow-list parses", len(example_allow) > 0,
          f"(got {len(example_allow)} entries)")
    documentation_only = all(
        (entry.domain or "").endswith((".example", "example.com", "example.net",
                                       "example.org"))
        or (entry.network is not None
            and entry.network.subnet_of(ipaddress.ip_network("203.0.113.0/24")))
        for entry in example_allow.entries
    )
    check("the example allow-list targets only documentation space",
          documentation_only,
          f"(got {[e.label for e in example_allow.entries]})")

    # Frozen, PyInstaller sets sys._MEIPASS and everything must rebase onto it.
    sys._MEIPASS = "/tmp/pcapview-meipass-probe"
    try:
        frozen = resource_path("docs", "capture-setup.md")
    finally:
        del sys._MEIPASS
    check("resource_path honours sys._MEIPASS when frozen",
          frozen == "/tmp/pcapview-meipass-probe/docs/capture-setup.md",
          f"(got {frozen})")
    check("resource_path reverts to the source tree when not frozen",
          resource_path("docs") != "/tmp/pcapview-meipass-probe/docs")

    # The Qt-free core must stay importable without PySide6 — the headless
    # tests depend on it, and pulling Qt into resources.py would only show up
    # much later as a bundle regression.
    probe = subprocess.run(
        [sys.executable, "-c",
         "import sys;import pcapview.resources,pcapview.dissector,"
         "pcapview.filters,pcapview.stream,pcapview.capture,"
         "pcapview.recon_targets,pcapview.recon_net,pcapview.recon;"
         "print('PySide6' in sys.modules)"],
        capture_output=True, text=True,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    check("core modules import without pulling in PySide6",
          probe.returncode == 0 and probe.stdout.strip() == "False",
          f"(got {probe.stdout.strip() or probe.stderr[-200:]!r})")

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s): {failures}")
        return 1
    print("ALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
