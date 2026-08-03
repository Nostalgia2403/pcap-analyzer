"""Test doubles shared by the headless smoke tests and the GUI self-test."""

from __future__ import annotations

import logging
import os
import socket
import urllib.parse

from scapy.supersocket import SuperSocket

from pcapview import recon_net


class FakeBpfSocket(SuperSocket):
    """Stands in for a real BPF socket so capture can be tested unprivileged.

    A pipe provides readability so scapy's real select/sniff loop drives it;
    each recv() hands back the next packet. `fail_after` simulates an
    interface disappearing mid-capture.
    """

    def __init__(self, packets, fail_after=None):
        self._packets = list(packets)
        self._fail_after = fail_after
        self._served = 0
        self._read_fd, self._write_fd = os.pipe()
        os.write(self._write_fd, b"x" * len(self._packets))

    def fileno(self):
        if self._read_fd is None:
            raise OSError("simulated: socket already closed")
        return self._read_fd

    def recv(self, x=0):
        if self._read_fd is None:
            raise OSError("simulated: socket already closed")
        os.read(self._read_fd, 1)
        if self._fail_after is not None and self._served >= self._fail_after:
            raise OSError("simulated: capture device went away")
        packet = self._packets[self._served]
        self._served += 1
        return packet

    def close(self):
        # Must be idempotent, and must forget the descriptors once released.
        # scapy's SuperSocket.__del__ calls close() again at GC time, long
        # after stop_capture() closed us — by then the OS may have recycled
        # those numbers to an unrelated file, and closing them a second time
        # yanks that file's descriptor out from under it (EBADF on the next
        # write, in whatever code happens to be running).
        for attr in ("_read_fd", "_write_fd"):
            fd = getattr(self, attr, None)
            if fd is None:
                continue
            setattr(self, attr, None)
            try:
                os.close(fd)
            except OSError:
                pass


class DissectionWarningSocket(FakeBpfSocket):
    """Warns from the sniffer thread the way scapy's dissection does.

    Real captures dissect on the sniffer thread, so a packet scapy dislikes
    (e.g. a TLS cipher suite it cannot instantiate) logs a warning there. It
    says nothing about the capture and must not be reported as one.
    """

    MESSAGE = "TLS cipher suite not usable. Is the cryptography Python module installed?"

    def recv(self, x=0):
        packet = super().recv(x)
        logging.getLogger("scapy.runtime").warning(self.MESSAGE)
        return packet


class _FakeHTTPResponse:
    """A context-managed, read()-able stand-in for urllib's response object."""

    def __init__(self, body: bytes):
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class _FakeWhoisSocket:
    """A one-shot in-memory socket returning a single canned WHOIS reply."""

    def __init__(self, text: str):
        self._data = text.encode("utf-8")
        self._delivered = False

    def sendall(self, data):
        pass

    def recv(self, bufsize):
        if self._delivered:
            return b""
        self._delivered = True
        return self._data

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False


# a.root-servers.net — a stable, unmistakably public address. Used only as a
# value to compare against in FakeReconTransport.resolve; nothing connects.
_ROUTABLE_ADDRESS = "198.41.0.4"


class FakeReconTransport:
    """Stands in for recon_net's real HTTPS opener and WHOIS socket.

    This is deliberately a fake at the transport boundary — the thing
    recon_net._https_get and _whois_raw_query call — rather than a
    replacement for recon.py's provider functions. Responses are scripted per
    host with queue_https()/queue_whois() and consumed in order, so
    recon_net's own logic (the PROVIDER_HOSTS check, redirect refusal, 429/503
    retry honouring Retry-After, JSON parsing, audit logging, per-host rate
    limiting) runs for real against canned data instead of the network.

    Also usable directly as the `net=` argument to ReconSession: its
    doh_query/rdap_lookup/crt_sh_search/whois_query methods call the real
    recon_net functions with this instance injected as their opener/connect,
    so provider-level tests exercise the same real request logic.
    """

    def __init__(self):
        self.calls: list[tuple[str, str]] = []   # (host, url) per HTTPS attempt
        self.headers: list[dict] = []             # request headers per attempt
        self.whois_calls: list[str] = []          # host per WHOIS attempt
        self.resolve_calls: list[str] = []        # host per referral resolution
        self._https_queue: dict[str, list] = {}
        self._whois_queue: dict[str, list[str]] = {}
        self._addresses: dict[str, str] = {}

    def queue_https(self, host: str, response) -> None:
        """response: bytes for a 200 OK body, or a urllib.error.HTTPError."""
        self._https_queue.setdefault(host, []).append(response)

    def queue_whois(self, host: str, text: str) -> None:
        self._whois_queue.setdefault(host, []).append(text)

    def set_address(self, host: str, address: str) -> None:
        """Make a WHOIS referral host resolve to `address` for the safety check.

        Point one at 169.254.169.254 to test the metadata-endpoint refusal.

        Unset hosts resolve to _ROUTABLE_ADDRESS. That cannot be documentation
        space like the rest of this repo's fixtures: ipaddress counts RFC 5737
        as private, so _is_forbidden_address rejects it — correctly, since it
        is not routable — and every referral test would fail for the wrong
        reason. It is only ever compared, never connected to.
        """
        self._addresses[host] = address

    # --- OpenerDirector-compatible surface used by recon_net._https_get ---
    def open(self, request, timeout=None):
        host = urllib.parse.urlsplit(request.full_url).hostname
        self.calls.append((host, request.full_url))
        # Recorded because a wrong Accept is invisible to a fake that only
        # matches on host: Cloudflare's DoH endpoint answers HTTP 400 to
        # application/json, so the provider was broken against the real
        # service while every offline test passed.
        self.headers.append(dict(request.header_items()))
        queue = self._https_queue.get(host)
        if not queue:
            raise AssertionError(
                f"FakeReconTransport: no HTTPS response queued for host {host!r}")
        response = queue.pop(0)
        if isinstance(response, Exception):
            raise response
        return _FakeHTTPResponse(response)

    # --- connect()-compatible surface used by recon_net._whois_raw_query ---
    def connect(self, address, timeout=None):
        host, _port = address
        self.whois_calls.append(host)
        queue = self._whois_queue.get(host)
        if not queue:
            raise AssertionError(
                f"FakeReconTransport: no WHOIS response queued for host {host!r}")
        return _FakeWhoisSocket(queue.pop(0))

    # --- getaddrinfo-compatible surface used by _check_referral_host ---
    def resolve(self, host, port=None):
        self.resolve_calls.append(host)
        address = self._addresses.get(host, _ROUTABLE_ADDRESS)
        family = (socket.AF_INET6 if ":" in address else socket.AF_INET)
        return [(family, socket.SOCK_STREAM, 6, "", (address, port or 43))]

    # --- the `net=` surface ReconSession / recon.py providers call ---
    def doh_query(self, target, qname, qtype, *, timeout=10, cancel_event=None):
        return recon_net.doh_query(target, qname, qtype, timeout=timeout,
                                    cancel_event=cancel_event, opener=self)

    def rdap_lookup(self, target, object_type, *, timeout=10, cancel_event=None):
        return recon_net.rdap_lookup(target, object_type, timeout=timeout,
                                      cancel_event=cancel_event, opener=self)

    def crt_sh_search(self, target, wildcard, *, timeout=25, cancel_event=None):
        return recon_net.crt_sh_search(target, wildcard, timeout=timeout,
                                        cancel_event=cancel_event, opener=self)

    def whois_query(self, target, *, timeout=10, cancel_event=None):
        return recon_net.whois_query(target, timeout=timeout,
                                      cancel_event=cancel_event,
                                      connect=self.connect, resolve=self.resolve)


class RefusingTransport:
    """A `net` whose every method fails the test if called at all.

    Denial must happen before dispatch: ReconSession.submit() authorizes a
    target synchronously and never starts a worker thread for a rejected one.
    Wiring this in as `net=` for a denied-target test proves that invariant
    directly — a bug that let submit() spawn workers before checking the
    allow-list would show up as an AssertionError here, not just as an empty
    result that could also mean "nothing happened to run yet".
    """

    def _refuse(self, *args, **kwargs):
        raise AssertionError(
            "RefusingTransport: recon attempted a network call for a denied target")

    doh_query = _refuse
    rdap_lookup = _refuse
    crt_sh_search = _refuse
    whois_query = _refuse
