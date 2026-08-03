"""The sole network-egress module for passive recon.

Qt-free, and the only module anywhere in pcapview/ permitted to import
urllib, socket, ssl or http.client — the recon-reviewer subagent greps for
that invariant on every review. Concentrating egress here is what makes the
allow-list (pcapview/recon_targets.py) an actual security boundary rather than
a convention every call site has to remember: every function below takes an
AllowedTarget, never a bare string, so a caller that skipped authorization has
no way to reach the network at all.

Three more invariants live here because a caller cannot enforce them either:
  - Redirects are never followed. A provider redirect is an arbitrary-host
    egress the allow-list never approved.
  - Every request goes to a host in _PROVIDER_HOSTS, checked against the
    assembled URL, not just implied by which function was called.
  - Requests are rate-limited and back off per host — crt.sh, rdap.org,
    Cloudflare DoH and Team Cymru are free community infrastructure this tool
    may end up sharing widely, so politeness is enforced here rather than
    trusted to each provider.
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .recon_targets import AllowedTarget, config_path

from . import __version__ as _VERSION

USER_AGENT = (
    f"PcapView/{_VERSION} (passive reconnaissance tool; queries only targets "
    f"the operator explicitly authorized; no automated crawling)"
)

# The complete set of hosts recon is permitted to contact. Checked against the
# assembled URL immediately before every HTTPS request opens — not just
# implied by which provider function was called, so a bug that builds the
# wrong URL fails closed instead of quietly reaching an unintended host.
PROVIDER_HOSTS = frozenset({
    "cloudflare-dns.com",
    "rdap.org",
    "crt.sh",
})

# The bootstrap WHOIS server for the referral chain (see whois_query). Not in
# PROVIDER_HOSTS because it is contacted over raw TCP port 43, not HTTPS.
IANA_WHOIS_HOST = "whois.iana.org"

DEFAULT_TIMEOUT = 10.0
CRT_SH_TIMEOUT = 25.0  # crt.sh is legitimately slow under load
WHOIS_TIMEOUT = 10.0

_MIN_HOST_INTERVAL = 1.0  # seconds between requests to the same provider host
_MAX_ATTEMPTS = 3
_BACKOFF_BASE = 1.5


class ReconTransportError(Exception):
    """A recon network request failed or was refused before it could complete."""


class ReconCancelled(ReconTransportError):
    """The session was stopped while a request was in flight or backing off."""


# --- audit log ---------------------------------------------------------------
AUDIT_LOG_ENV_VAR = "PCAPVIEW_RECON_AUDIT_LOG"


def audit_log_path() -> str:
    """Where outbound requests are recorded.

    Defaults to sitting next to the allow-list, so a test or self-test that
    overrides PCAPVIEW_RECON_TARGETS to a temp file also gets a hermetic audit
    log rather than writing into the developer's real ~/.config. Overridable
    independently via PCAPVIEW_RECON_AUDIT_LOG.
    """
    override = os.environ.get(AUDIT_LOG_ENV_VAR)
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return os.path.join(os.path.dirname(config_path()), "recon-audit.log")


def _write_audit_line(provider: str, host: str, target: AllowedTarget) -> None:
    """Append one audit line before the request that justifies it.

    Written before, not after, so a crash or a hung socket still leaves a
    trace of what was attempted. Never logs response bodies or headers — only
    who was asked about, from where, and under what authorization.
    """
    path = audit_log_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    line = (f"{timestamp}\tprovider={provider}\thost={host}\t"
            f"subject={target.value}\t{target.provenance}\n")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(line)


# --- rate limiting -------------------------------------------------------------
class _HostLimiter:
    """Serializes and paces requests to one provider host.

    Holding the lock for the *entire* request, not just the pacing sleep, is
    what caps concurrency at one in-flight request per host: a second worker
    blocks on acquire rather than firing in parallel, so a per-host cap needs
    no separate counter.
    """

    def __init__(self, min_interval: float = _MIN_HOST_INTERVAL):
        self._lock = threading.Lock()
        self._min_interval = min_interval
        self._last_release = 0.0

    def acquire(self, cancel_event: threading.Event | None) -> None:
        self._lock.acquire()
        wait = self._min_interval - (time.monotonic() - self._last_release)
        if wait > 0:
            if cancel_event is not None:
                if cancel_event.wait(timeout=wait):
                    self._lock.release()
                    raise ReconCancelled("cancelled while pacing a request")
            else:
                time.sleep(wait)

    def release(self) -> None:
        self._last_release = time.monotonic()
        self._lock.release()


_limiters_guard = threading.Lock()
_limiters: dict[str, _HostLimiter] = {}


def _limiter_for(host: str) -> _HostLimiter:
    """The (lazily-created, module-lifetime) limiter for one provider host.

    Passes _MIN_HOST_INTERVAL explicitly rather than relying on
    _HostLimiter's default — a default argument is bound once, at class
    definition time, so tests that patch _MIN_HOST_INTERVAL to run fast
    offline would silently have no effect on newly-created limiters otherwise.
    """
    with _limiters_guard:
        limiter = _limiters.get(host)
        if limiter is None:
            limiter = _HostLimiter(_MIN_HOST_INTERVAL)
            _limiters[host] = limiter
        return limiter


# --- HTTPS transport -----------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect.

    A provider redirect is egress to a host the allow-list never approved —
    following it silently would make PROVIDER_HOSTS a check on the *first*
    request only.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ReconTransportError(f"refused to follow redirect to {newurl}")


class ReconTrustStoreError(ReconTransportError):
    """No CA trust store is available, so no HTTPS provider can be verified."""


def ca_bundle_path() -> str | None:
    """The CA bundle to verify provider certificates against, or None.

    certifi rather than the OpenSSL defaults, because the defaults are absent
    in both environments this app actually runs in:

      - Frozen, there is no OpenSSL install at all. PyInstaller ships the
        _ssl extension but not the distribution's cert.pem, so every HTTPS
        provider fails with CERTIFICATE_VERIFY_FAILED on the user's machine
        while port-43 WHOIS — the one provider with no TLS — keeps working.
      - From source on a python.org framework build, the compiled-in path
        points inside the framework and only exists once the user has run
        Install Certificates.command. On a checkout where nobody has, the
        default context loads zero certificates.

    Returns None rather than raising so the caller decides: a missing trust
    store must fail the HTTPS request loudly, not silently downgrade
    verification.

    Every failure mode returns None, including ones that are not ImportError.
    This runs at import of a module the plain pcap viewer pulls in
    transitively, so a truncated or zero-byte cacert.pem — a partial pip
    install, a bad copy during a build — must not stop the app from opening a
    capture file. Recon degrades to a clear error at request time; packet
    viewing, which makes no requests at all, is unaffected.
    """
    try:
        import certifi
        path = certifi.where()
        return path if os.path.isfile(path) else None
    except Exception:
        return None


def _build_ssl_context() -> ssl.SSLContext | None:
    """A verifying SSL context, or None if there is nothing to verify against.

    Certificate verification and hostname checking are never disabled. If the
    bundle is missing, HTTPS fails — recon reads third-party data about
    targets, and an unverified answer is worse than no answer.
    """
    bundle = ca_bundle_path()
    if bundle is None:
        return None
    try:
        return ssl.create_default_context(cafile=bundle)
    except ssl.SSLError:
        # A present but unparseable bundle. Same reasoning as ca_bundle_path:
        # this must not take the packet viewer down at import.
        return None


_NO_TRUST_STORE_MESSAGE = (
    "no CA trust store available, so provider certificates cannot be "
    "verified — install certifi (pip install -r requirements.txt); "
    "if this is the bundled app, the build did not include it")


class _NoTrustStore(urllib.request.HTTPSHandler):
    """Stands in for the HTTPS handler when there is nothing to verify against.

    Refusing structurally, rather than relying on a guard in _https_get, is
    the point: the alternative is installing a default HTTPSHandler, which
    would quietly fall back to OpenSSL's empty store if that guard were ever
    moved. There is no configuration of this module that sends an unverified
    request.
    """

    def https_open(self, req):
        raise ReconTrustStoreError(_NO_TRUST_STORE_MESSAGE)


_ssl_context = _build_ssl_context()

# The HTTPSHandler carries the context explicitly; without it urllib builds one
# from the OpenSSL defaults, which is the empty store described above.
_opener = urllib.request.build_opener(
    _NoRedirect,
    urllib.request.HTTPSHandler(context=_ssl_context)
    if _ssl_context is not None else _NoTrustStore(),
)


def _sleep_for_retry(attempt: int, retry_after: str | None,
                      cancel_event: threading.Event | None) -> None:
    if retry_after is not None:
        try:
            delay = float(retry_after)
        except ValueError:
            delay = _BACKOFF_BASE ** attempt
    else:
        delay = _BACKOFF_BASE ** attempt + random.uniform(0, 0.5)
    if cancel_event is not None:
        if cancel_event.wait(timeout=delay):  # blocks up to `delay`; True = cancelled
            raise ReconCancelled("cancelled during backoff")
    else:
        time.sleep(delay)


def _https_get(url: str, *, timeout: float,
                cancel_event: threading.Event | None,
                accept: str = "application/json",
                opener=None) -> bytes:
    """GET url, enforcing the host allow-list, redirect refusal and backoff.

    Retries only on 429/503 (honouring Retry-After when present) and on
    connection-level failures; any other 4xx is returned to the caller as an
    answer — a 404 from RDAP means "no record", not "try again".

    `opener` defaults to the module's redirect-refusing OpenerDirector; tests
    inject an object with a matching `.open(request, timeout=...)` so this
    function's real host-allow-list/backoff/retry logic runs against canned
    responses instead of the network (see tests/fakes.py:FakeReconTransport).
    """
    host = urllib.parse.urlsplit(url).hostname
    if host not in PROVIDER_HOSTS:
        raise ReconTransportError(f"refusing to contact unlisted host {host!r}")
    if cancel_event is not None and cancel_event.is_set():
        raise ReconCancelled("cancelled before request")

    active_opener = opener if opener is not None else _opener
    if opener is None and _ssl_context is None:
        # Belt and braces: _NoTrustStore would refuse this anyway. Raising
        # here as well means the error arrives before the rate limiter and the
        # retry loop, and says what is actually wrong — left to urllib it
        # surfaces as CERTIFICATE_VERIFY_FAILED / "unable to get local issuer
        # certificate", which reads like the provider's certificate is bad
        # rather than like this build has no trust store.
        raise ReconTrustStoreError(_NO_TRUST_STORE_MESSAGE)
    limiter = _limiter_for(host)
    limiter.acquire(cancel_event)
    try:
        last_exc: Exception | None = None
        for attempt in range(_MAX_ATTEMPTS):
            if cancel_event is not None and cancel_event.is_set():
                raise ReconCancelled("cancelled before request")
            request = urllib.request.Request(
                url, headers={"User-Agent": USER_AGENT, "Accept": accept})
            try:
                with active_opener.open(request, timeout=timeout) as response:
                    return response.read()
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 503) and attempt < _MAX_ATTEMPTS - 1:
                    _sleep_for_retry(attempt, exc.headers.get("Retry-After"), cancel_event)
                    last_exc = exc
                    continue
                if exc.code == 404:
                    return b""
                raise ReconTransportError(f"{url}: HTTP {exc.code}") from exc
            except (urllib.error.URLError, TimeoutError, socket.timeout,
                    ssl.SSLError, ConnectionError) as exc:
                if attempt < _MAX_ATTEMPTS - 1:
                    _sleep_for_retry(attempt, None, cancel_event)
                    last_exc = exc
                    continue
                raise ReconTransportError(f"{url}: {exc}") from exc
        raise ReconTransportError(f"{url}: exhausted retries") from last_exc
    finally:
        limiter.release()


# --- public transport primitives ------------------------------------------
# Every one of these takes the AllowedTarget that authorized the query — never
# a bare string — so recon.py (the only caller) cannot reach the network for
# anything the allow-list did not approve.

def https_get_json(target: AllowedTarget, provider: str, host: str, path: str,
                    query: dict | None = None, *,
                    timeout: float = DEFAULT_TIMEOUT,
                    cancel_event: threading.Event | None = None,
                    accept: str = "application/json",
                    opener=None):
    """GET a JSON document from a fixed provider host, for an authorized target.

    `path` and `query` are provider-specific (an RDAP path, a crt.sh query
    string); `target` exists so every request is auditable and so this
    function is unreachable without an AllowedTarget in hand. `opener` is the
    same test seam as _https_get's.

    Re-verifying the target here rather than trusting it from construction is
    what closes the gap frozen=True leaves open: object.__setattr__ can swap a
    token's host after authorization, and this is the last point before the URL
    is assembled. Every HTTPS provider funnels through here, so one check
    covers doh_query, rdap_lookup and crt_sh_search too.
    """
    target.verify()
    url = f"https://{host}{path}"
    if query:
        url += "?" + urllib.parse.urlencode(query, quote_via=urllib.parse.quote)
    _write_audit_line(provider, host, target)
    body = _https_get(url, timeout=timeout, cancel_event=cancel_event,
                      accept=accept, opener=opener)
    if not body:
        return None
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise ReconTransportError(f"{url}: response was not valid JSON ({exc})") from exc


def doh_query(target: AllowedTarget, qname: str, qtype: str, *,
              timeout: float = DEFAULT_TIMEOUT,
              cancel_event: threading.Event | None = None,
              opener=None) -> dict:
    """DNS-over-HTTPS JSON query via Cloudflare, for an authorized target.

    `qname` is the actual name placed on the wire and may differ from
    target.value — a reverse lookup queries an in-addr.arpa/ip6.arpa name, and
    an ASN lookup queries a Team Cymru name — but every query still carries
    the AllowedTarget it is being made on behalf of, for the audit trail.

    The Accept header is not decoration: cloudflare-dns.com/dns-query serves
    RFC 8484 wire-format by default and answers HTTP 400 to anything asking for
    application/json. application/dns-json is what selects the JSON API.
    """
    result = https_get_json(
        target, "dns-over-https", "cloudflare-dns.com", "/dns-query",
        {"name": qname, "type": qtype},
        timeout=timeout, cancel_event=cancel_event,
        accept="application/dns-json", opener=opener)
    return result or {}


def rdap_lookup(target: AllowedTarget, object_type: str, *,
                 timeout: float = DEFAULT_TIMEOUT,
                 cancel_event: threading.Event | None = None,
                 opener=None):
    """RDAP (structured WHOIS successor) lookup via rdap.org.

    object_type is "domain" or "ip"; rdap.org resolves the correct
    registry-specific RDAP server itself and returns its answer, so this is a
    single request with no client-side referral chasing.
    """
    # Quoted rather than interpolated even though _normalize_host/_normalize_ip
    # already guarantee a safe character set — the guarantee belongs next to
    # the URL being built, not inherited from a module three files away.
    quoted = urllib.parse.quote(target.value, safe="")
    return https_get_json(
        target, "rdap", "rdap.org", f"/{object_type}/{quoted}",
        timeout=timeout, cancel_event=cancel_event, opener=opener)


def crt_sh_search(target: AllowedTarget, wildcard: bool, *,
                   timeout: float = CRT_SH_TIMEOUT,
                   cancel_event: threading.Event | None = None,
                   opener=None) -> list:
    """Certificate-transparency log search via crt.sh.

    wildcard=True issues the "%25." prefix form (crt.sh's percent-encoded
    wildcard), which is only meaningful — and only permitted by the caller —
    when the authorizing entry sets subdomains = true.
    """
    query_value = f"%.{target.value}" if wildcard else target.value
    result = https_get_json(
        target, "crt.sh", "crt.sh", "/", {"q": query_value, "output": "json"},
        timeout=timeout, cancel_event=cancel_event, opener=opener)
    return result or []


# --- port-43 WHOIS fallback -------------------------------------------------
_WHOIS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$", re.ASCII)


def _looks_like_hostname(value: str) -> bool:
    """True for a plausible DNS hostname — explicitly false for anything an
    IP-address parser would accept.

    A WHOIS referral is meant to name a server by hostname; port 43 traffic is
    unencrypted with no certificate to pin, so a spoofed or manipulated
    referral that names an address would redirect the connection to a host of
    the attacker's choosing, including link-local and internal ranges.

    Rejecting IP literals needs more than `ipaddress.ip_address()`. The
    resolver also accepts inet_aton's hex/octal/short forms — `0x7f.0x1` and
    `0xa9.0xfe.0xa9.0xfe` are 127.0.0.1 and 169.254.169.254 — and those parse
    as neither an ipaddress literal nor an all-digit label. So this asks the
    resolver itself whether the value is numeric, and separately insists the
    TLD look like a real TLD, since no numeric form survives an alphabetic
    final label.
    """
    if not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    # Whatever the platform resolver would treat as a numeric address is an
    # address, regardless of how it is spelled.
    try:
        socket.getaddrinfo(value, None, flags=socket.AI_NUMERICHOST)
        return False
    except Exception:
        pass

    labels = value.lower().split(".")
    if len(labels) < 2:
        return False
    if not all(len(label) <= 63 and _WHOIS_LABEL_RE.match(label) for label in labels):
        return False
    # A real TLD is alphabetic; this is what closes every remaining numeric
    # spelling, and it also rejects Unicode homoglyph hosts, since the label
    # pattern above is ASCII-only.
    return labels[-1].isascii() and labels[-1].isalpha()


def _is_forbidden_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for any address a WHOIS server has no business living on.

    169.254.169.254 is the one that matters — the cloud metadata endpoint, the
    classic SSRF destination — but loopback, RFC 1918, CGNAT and the reserved
    ranges are all equally illegitimate for a public registry server, and
    excluding them costs nothing.
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified
            or ip in _CGNAT_NETWORK)


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_HEX_LABEL_RE = re.compile(r"^[0-9a-f]{8}$", re.ASCII)


def _embedded_addresses(hostname: str):
    """Yield every IP address spelled out inside a hostname's labels.

    Wildcard-DNS services (nip.io, sslip.io, xip.io) resolve a name to an
    address encoded in the name itself, which is how an attacker turns
    "must be a hostname, not an IP" into a connection to 169.254.169.254
    anyway. The encodings are dotted (1.2.3.4.nip.io), dashed
    (169-254-169-254.nip.io) and hex (a9fea9fe.nip.io).

    This is a syntactic pre-filter, not the real defence — _resolves_safely
    below is. It exists because it catches the attack without a DNS round trip
    and keeps working when the resolver is the thing lying.
    """
    labels = hostname.lower().split(".")
    for index in range(len(labels) - 3):
        try:
            yield ipaddress.ip_address(".".join(labels[index:index + 4]))
        except ValueError:
            pass
    for label in labels:
        try:
            yield ipaddress.ip_address(label.replace("-", "."))
        except ValueError:
            pass
        if _HEX_LABEL_RE.match(label):
            yield ipaddress.ip_address(int(label, 16))


def _check_referral_host(host: str, *, resolve=None) -> None:
    """Refuse a WHOIS referral that names, encodes, or resolves to a bad address.

    `resolve` defaults to socket.getaddrinfo; tests inject a fake with the same
    (host, port) -> addrinfo-list signature so this runs for real offline.

    There is a residual TOCTOU here — the name is resolved for the check and
    resolved again by connect() — which is inherent to checking a hostname
    rather than pinning the address, and is bounded by the fact that port-43
    WHOIS is unauthenticated cleartext to begin with. The syntactic check above
    is not subject to it.
    """
    for embedded in _embedded_addresses(host):
        if _is_forbidden_address(embedded):
            raise ReconTransportError(
                f"refusing WHOIS referral to {host!r}: it encodes the "
                f"non-routable address {embedded}")

    lookup = resolve if resolve is not None else socket.getaddrinfo
    try:
        infos = lookup(host, 43)
    except OSError as exc:
        raise ReconTransportError(
            f"refusing WHOIS referral to {host!r}: {exc}") from exc
    for info in infos:
        address = info[4][0]
        try:
            resolved = ipaddress.ip_address(address)
        except ValueError:
            continue
        if _is_forbidden_address(resolved):
            raise ReconTransportError(
                f"refusing WHOIS referral to {host!r}: it resolves to the "
                f"non-routable address {resolved}")


def _whois_raw_query(host: str, query: str, timeout: float,
                      cancel_event: threading.Event | None,
                      connect=None) -> str:
    """`connect` defaults to socket.create_connection; tests inject a fake
    matching its (address, timeout=...) -> context-managed-socket signature.
    """
    if cancel_event is not None and cancel_event.is_set():
        raise ReconCancelled("cancelled before request")
    open_connection = connect if connect is not None else socket.create_connection
    limiter = _limiter_for(host)
    limiter.acquire(cancel_event)
    try:
        with open_connection((host, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode("ascii", errors="ignore"))
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError as exc:
        raise ReconTransportError(f"whois {host}: {exc}") from exc
    finally:
        limiter.release()


def whois_query(target: AllowedTarget, *, timeout: float = WHOIS_TIMEOUT,
                 cancel_event: threading.Event | None = None,
                 connect=None, resolve=None) -> str:
    """Legacy port-43 WHOIS, used only as a fallback when a TLD has no RDAP.

    Bootstraps from IANA's root WHOIS server and follows exactly one referral
    — the standard way WHOIS clients resolve the right registry server. The
    referred hostname is validated as a syntactically plausible WHOIS server
    name before being contacted; PROVIDER_HOSTS does not apply here because
    the destination is only known after IANA's answer, not before the request
    — the same reason this path exists only as a fallback behind RDAP, which
    is a single fixed-host request. `connect` is the same test seam as
    _whois_raw_query's; `resolve` is _check_referral_host's.

    The referral is checked twice over: _looks_like_hostname refuses anything
    that is an address in any spelling, and _check_referral_host refuses a name
    that encodes or resolves to a non-routable one.
    """
    target.verify()
    _write_audit_line("whois-iana", IANA_WHOIS_HOST, target)
    bootstrap = _whois_raw_query(IANA_WHOIS_HOST, target.value, timeout, cancel_event, connect)

    referral = None
    for line in bootstrap.splitlines():
        if line.lower().startswith("refer:"):
            referral = line.split(":", 1)[1].strip()
            break
    if not referral:
        return bootstrap
    if not _looks_like_hostname(referral):
        raise ReconTransportError(
            f"IANA referred to {referral!r}, which is not a plausible WHOIS "
            f"hostname — refusing to follow it")
    _check_referral_host(referral, resolve=resolve)

    _write_audit_line("whois-referral", referral, target)
    return _whois_raw_query(referral, target.value, timeout, cancel_event, connect)
