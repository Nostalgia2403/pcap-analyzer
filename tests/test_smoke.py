#!/usr/bin/env python
"""Headless smoke tests: dissection, display filters, TCP stream reassembly.

Run with:  .venv/bin/python tests/test_smoke.py
No Qt required — exercises only the core (Qt-free) modules.
"""

import ast
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(__file__), "..")))

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from tests.fakes import (  # noqa: E402
    DissectionWarningSocket,
    FakeBpfSocket,
)
from pcapview.capture import (  # noqa: E402
    CaptureError,
    CaptureSession,
    list_interfaces,
    wrap_socket_error,
)
from pcapview.dissector import (  # noqa: E402
    PacketRecord,
    build_layer_tree,
    dissect_packet,
    is_http,
    is_tls,
    load_pcap,
    tls_handshake_types,
    tls_sni,
)
from pcapview.colorrules import (  # noqa: E402
    NO_RULE,
    RULES,
    colors_for,
    is_bad,
    rule_index_for,
)
from pcapview.columns import (  # noqa: E402
    COLUMN_SPECS,
    DEFAULT_LAYOUT,
    resolve_layout,
)
from pcapview.filters import FilterError, compile_filter  # noqa: E402
from pcapview.prefs import (  # noqa: E402
    DARK,
    LIGHT,
    SYSTEM,
    THEMES,
    MemoryPrefs,
    decode_columns,
    encode_columns,
    normalize_theme,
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

    print("== columns ==")

    # The packet list is Qt, but what a column *is* deliberately is not, so the
    # header text and cell text are checkable without a QApplication.
    defaults = resolve_layout(DEFAULT_LAYOUT)
    check("default layout is the seven original columns",
          [s.title for s in defaults]
          == ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"],
          f"(got {[s.title for s in defaults]})")

    # A saved layout outlives the version that wrote it: unknown keys are
    # columns this build dropped, and must degrade rather than crash.
    check("unknown column keys are dropped",
          [s.key for s in resolve_layout(["no", "nonesuch", "proto"])] == ["no", "proto"])
    check("duplicate column keys collapse",
          [s.key for s in resolve_layout(["no", "no", "time"])] == ["no", "time"])
    check("an empty layout falls back to the defaults",
          [s.key for s in resolve_layout([])] == DEFAULT_LAYOUT)
    check("an all-unknown layout falls back to the defaults",
          [s.key for s in resolve_layout(["gone", "also-gone"])] == DEFAULT_LAYOUT)

    # Extractors must return text for every record — the model hands the result
    # straight to Qt as DisplayRole.
    non_strings = [
        (spec.key, rec.number)
        for spec in COLUMN_SPECS.values()
        for rec in records
        if not isinstance(spec.extract(rec), str)
    ]
    check("every column extractor returns a string for every packet",
          not non_strings, f"(got {non_strings[:5]})")

    check("No. column renders the packet number", COLUMN_SPECS["no"].extract(first) == "1")
    check("Protocol column renders the protocol",
          COLUMN_SPECS["proto"].extract(first) == "DNS")
    check("Length column renders the frame length",
          COLUMN_SPECS["len"].extract(first) == str(first.length))

    dns_over_udp = COLUMN_SPECS["dport"].extract(first)
    check("Dst Port column reads the UDP header", dns_over_udp == "53",
          f"(got {dns_over_udp!r})")
    check("Src Port column reads the TCP header",
          COLUMN_SPECS["sport"].extract(syn) == "52344",
          f"(got {COLUMN_SPECS['sport'].extract(syn)!r})")
    arp = next((r for r in records if r.protocol == "ARP"), None)
    if arp is not None:
        check("port columns are blank for a portless packet",
              COLUMN_SPECS["sport"].extract(arp) == ""
              and COLUMN_SPECS["dport"].extract(arp) == "")

    sni_rows = [r for r in records if COLUMN_SPECS["sni"].extract(r)]
    check("TLS SNI column finds the ClientHello server name",
          [COLUMN_SPECS["sni"].extract(r) for r in sni_rows] == ["example.com"],
          f"(got {[COLUMN_SPECS['sni'].extract(r) for r in sni_rows]})")

    print("== coloring rules ==")

    def rule_name(rec):
        index = rule_index_for(rec)
        return RULES[index].name if index != NO_RULE else None

    check("DNS packets take the DNS rule", rule_name(first) == "DNS",
          f"(got {rule_name(first)})")
    check("HTTP packets take the HTTP rule", rule_name(http_reqs[0]) == "HTTP",
          f"(got {rule_name(http_reqs[0])})")
    check("plain TCP takes the TCP rule", rule_name(syn) == "TCP",
          f"(got {rule_name(syn)})")
    tls_rec = next(r for r in records if r.protocol.startswith("TLSv1"))
    check("versioned TLS takes the TLS rule", rule_name(tls_rec) == "TLS",
          f"(got {rule_name(tls_rec)})")

    # Order is the whole point of a first-match-wins table: HTTP and DNS ride
    # on TCP and UDP, so a later TCP rule must not shadow them.
    names = [rule.name for rule in RULES]
    check("bad-packet rule is evaluated first", names[0] == "Bad packet",
          f"(got {names[0]})")
    for specific, general in [("HTTP", "TCP"), ("DNS", "UDP"), ("TLS", "TCP")]:
        check(f"{specific} is tested before {general}",
              names.index(specific) < names.index(general))

    # The bad-packet predicate is a heuristic over the Info string, since
    # PacketRecord carries no malformed flag. Pin down both directions.
    def fake(info, protocol="TCP"):
        return PacketRecord(number=1, time=0.0, src="", dst="", protocol=protocol,
                            length=0, info=info, raw=b"", pkt=None)

    check("a reset is a bad packet", is_bad(fake("52344 → 80 [RST, ACK] Seq=1")))
    check("a bare RST is a bad packet", is_bad(fake("52344 → 80 [RST] Seq=1")))
    check("a dissection failure is a bad packet",
          is_bad(fake("[dissection failed]", protocol="?")))
    check("a normal SYN is not a bad packet", not is_bad(fake("52344 → 80 [SYN] Seq=0")))
    check("an ACK is not a bad packet", not is_bad(fake("80 → 52344 [ACK] Seq=1")))
    # The flag scan is scoped to the first bracketed group precisely so payload
    # text elsewhere in the line cannot read as a flag.
    check("RST outside the flag list is not a bad packet",
          not is_bad(fake("53 → 52344 [ACK] Standard query response RST.example.com")))
    check("a reset outranks its protocol rule",
          RULES[rule_index_for(fake("52344 → 80 [RST, ACK]"))].name == "Bad packet")

    check("no sample packet is flagged bad",
          not [r.number for r in records if is_bad(r)],
          f"(got {[r.number for r in records if is_bad(r)]})")

    # Every rule must define both themes, or a row goes unreadable on one.
    incomplete = [rule.name for rule in RULES
                  if not (len(rule.light) == len(rule.dark) == 2)
                  or not all(c.startswith("#") and len(c) == 7
                             for c in rule.light + rule.dark)]
    check("every rule defines a light and a dark colour pair", not incomplete,
          f"(got {incomplete})")
    check("colors_for returns None for an unmatched row", colors_for(NO_RULE, False) is None)
    check("colors_for differs between themes",
          all(colors_for(i, False) != colors_for(i, True) for i in range(len(RULES))))

    print("== preferences ==")

    layout = [("no", 60), ("proto", 80), ("info", 400)]
    check("column layout round-trips", decode_columns(encode_columns(layout)) == layout)

    # A corrupt or hand-edited plist must mean "no saved layout", never a
    # failure to launch — resolve_layout then supplies the defaults.
    for label, blob in [("malformed json", "{not json"), ("wrong shape", '"hello"'),
                        ("null", "null"), ("empty string", "")]:
        check(f"decode_columns tolerates {label}", decode_columns(blob) == [])
    check("decode_columns keeps good entries beside bad ones",
          decode_columns('[{"key":"no","width":60},42,{"key":"proto"}]')
          == [("no", 60), ("proto", 0)])
    check("decode_columns rejects a non-numeric width",
          decode_columns('[{"key":"no","width":"wide"}]') == [("no", 0)])

    check("known theme names survive normalization",
          [normalize_theme(t) for t in THEMES] == list(THEMES))
    # An unreadable stored value must hand appearance back to macOS, never
    # strand the user in a theme they cannot see well enough to change.
    for bad in ["", "solarized", "DARK", "1", None]:
        check(f"unknown theme {bad!r} falls back to system",
              normalize_theme(bad) == SYSTEM)
    check("theme names are distinct", len({SYSTEM, LIGHT, DARK}) == 3)

    store = MemoryPrefs()
    check("MemoryPrefs returns the default when unset",
          store.get("ui/columns", "fallback") == "fallback")
    store.set("ui/columns", "value")
    check("MemoryPrefs returns what was set", store.get("ui/columns", "fallback") == "value")

    print("== egress boundary (static check) ==")

    # PcapView opens no network connections at all. It reads capture files and
    # a BPF device; nothing it does requires reaching out, so ANY module here
    # importing a networking library is a bug — there is no exception, and
    # there should never be one again. (Recon, which did need egress, now
    # lives in its own repo precisely so this rule can be absolute.)
    #
    # An ast scan catches this even when the import is buried in a function
    # body or written as a dynamic import, unlike a plain text grep. The walk
    # is recursive: a future pcapview/providers/ package is exactly where this
    # would otherwise be missed.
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
    check("no module under pcapview/ imports a networking library",
          not offenders, f"(found: {offenders})")

    print("== bundled resources ==")

    from pcapview.resources import resource_path

    # From a checkout, paths resolve against the repo root.
    check("resource_path finds the capture setup doc",
          os.path.isfile(resource_path("docs", "capture-setup.md")),
          f"(got {resource_path('docs', 'capture-setup.md')})")
    check("resource_path finds the sample capture",
          os.path.isfile(resource_path("samples", "sample.pcap")))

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
         "pcapview.columns,pcapview.colorrules,pcapview.prefs;"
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
