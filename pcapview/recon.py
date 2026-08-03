"""Recon providers and the threaded session that runs them.

Qt-free by design so headless tests can exercise the whole session lifecycle
without a GUI (see CLAUDE.md's Qt-free core list).

Every provider function takes the AllowedTarget that authorizes it and a
`net` object — normally the pcapview.recon_net module, swapped for a fake in
tests — so this module never imports urllib/socket itself; recon_net.py is
still the only place that can reach the network (see ReconSession below and
the module docstring on recon_net.py for why that matters).

Threading contract (mirrors pcapview/capture.py's CaptureSession, documented
in CLAUDE.md):
  - Worker threads ONLY append ReconEvent to a deque. They never touch Qt.
  - The GUI drains the deque on a timer, in the GUI thread.
  - submit() authorizes synchronously in the calling thread — a rejected
    target raises TargetNotAllowed before any thread exists, exactly like
    CaptureSession.start() opening its socket in the caller's thread.
  - stop() sets a cancel flag; it does not join worker threads. Workers are
    daemons bounded by recon_net's per-request timeout, and any result that
    finishes after stop() is discarded rather than delivered.
"""

from __future__ import annotations

import ipaddress
import threading
from collections import deque
from dataclasses import dataclass

from . import recon_net
from .recon_net import ReconCancelled, ReconTransportError
from .recon_targets import AllowedTarget, AllowList, TargetNotAllowed

# DNS record types the "dns" provider asks for, one DoH query each — DoH's
# JSON API takes a single type per request, so a full lookup is this many
# sequential, rate-limited requests to Cloudflare.
DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA")

PROVIDER_NAMES = ("dns", "rdns", "whois", "ct", "asn")
PROVIDER_LABELS = {
    "dns": "DNS",
    "rdns": "Reverse DNS",
    "whois": "RDAP / WHOIS",
    "ct": "Certificate transparency",
    "asn": "ASN / country",
}


class ReconProviderError(Exception):
    """A provider was asked about a target it does not apply to."""


class ReconSessionStopped(Exception):
    """submit() was called after stop()."""


# --- providers ---------------------------------------------------------------
def provider_dns(target: AllowedTarget, net, cancel_event) -> dict:
    """A/AAAA/CNAME/MX/NS/TXT/SOA for a hostname target."""
    if target.kind != "host":
        raise ReconProviderError("DNS lookup applies to hostnames, not addresses")
    records: dict[str, list[str]] = {}
    for record_type in DNS_RECORD_TYPES:
        answer = net.doh_query(target, target.value, record_type, cancel_event=cancel_event)
        values = [item["data"] for item in answer.get("Answer", []) or []
                  if isinstance(item, dict) and "data" in item]
        if values:
            records[record_type] = values
    return records


def _reverse_dns_name(address) -> str:
    if address.version == 4:
        return f"{'.'.join(reversed(str(address).split('.')))}.in-addr.arpa"
    nibbles = address.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".ip6.arpa"


def provider_reverse_dns(target: AllowedTarget, net, cancel_event) -> dict:
    """PTR lookup for an IP target."""
    if target.kind != "ip":
        raise ReconProviderError("reverse DNS applies to addresses, not hostnames")
    address = ipaddress.ip_address(target.value)
    qname = _reverse_dns_name(address)
    answer = net.doh_query(target, qname, "PTR", cancel_event=cancel_event)
    names = [item["data"] for item in answer.get("Answer", []) or []
             if isinstance(item, dict) and "data" in item]
    return {"names": names}


def provider_whois(target: AllowedTarget, net, cancel_event) -> dict:
    """RDAP first; falls back to legacy port-43 WHOIS when RDAP has nothing.

    RDAP replaces text WHOIS parsing wherever a registry supports it — most
    do, today — which is why the fallback only fires when RDAP itself failed
    or came back empty, not on every lookup.
    """
    object_type = "domain" if target.kind == "host" else "ip"
    try:
        record = net.rdap_lookup(target, object_type, cancel_event=cancel_event)
    except ReconCancelled:
        raise
    except ReconTransportError:
        record = None
    if record:
        return {"source": "rdap", "record": record}

    text = net.whois_query(target, cancel_event=cancel_event)
    return {"source": "whois", "record": text}


def provider_certificates(target: AllowedTarget, net, cancel_event) -> dict:
    """Certificate-transparency history via crt.sh, for a hostname target."""
    if target.kind != "host":
        raise ReconProviderError("certificate-transparency search applies to hostnames")
    # The wildcard form is only meaningful — and only in scope — when the
    # authorizing entry itself covers subdomains; searching wider than the
    # user's own authorization would defeat the point of the allow-list.
    wildcard = bool(target.entry.subdomains)
    raw = net.crt_sh_search(target, wildcard, cancel_event=cancel_event)

    seen = {}
    for row in raw or []:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value", "")).split("\n"):
            name = name.strip().lower()
            if not name:
                continue
            existing = seen.get(name)
            not_before = row.get("not_before")
            if existing is None or (not_before and not_before < existing.get("not_before", "")):
                seen[name] = {
                    "not_before": not_before,
                    "not_after": row.get("not_after"),
                    "issuer": row.get("issuer_name"),
                }
    return {"names": seen}


def _cymru_reverse_name(address) -> str:
    if address.version == 4:
        return f"{'.'.join(reversed(str(address).split('.')))}.origin.asn.cymru.com"
    nibbles = address.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def _txt_values(answer: dict) -> list[str]:
    values = []
    for item in answer.get("Answer", []) or []:
        if isinstance(item, dict) and "data" in item:
            values.append(str(item["data"]).strip('"'))
    return values


def provider_asn(target: AllowedTarget, net, cancel_event) -> dict:
    """ASN, BGP prefix, country and registry for an IP, via Team Cymru.

    Keyless: two DNS TXT lookups against Cymru's origin/AS-name mirrors.
    Cymru's pipe-delimited reply format is documented at
    https://team-cymru.com/community-services/ip-asn-mapping/.
    """
    if target.kind != "ip":
        raise ReconProviderError("ASN lookup applies to addresses, not hostnames")
    address = ipaddress.ip_address(target.value)
    origin_answer = net.doh_query(
        target, _cymru_reverse_name(address), "TXT", cancel_event=cancel_event)
    origin_rows = _txt_values(origin_answer)
    if not origin_rows:
        return {}

    fields = [part.strip() for part in origin_rows[0].split("|")]
    result = {
        "asn": fields[0] if len(fields) > 0 else None,
        "prefix": fields[1] if len(fields) > 1 else None,
        "country": fields[2] if len(fields) > 2 else None,
        "registry": fields[3] if len(fields) > 3 else None,
        "allocated": fields[4] if len(fields) > 4 else None,
    }
    asn = result["asn"]
    if asn and asn.isascii() and asn.isdigit():  # str.isdigit() accepts ٤٢ and ４２
        name_answer = net.doh_query(
            target, f"AS{asn}.asn.cymru.com", "TXT", cancel_event=cancel_event)
        name_rows = _txt_values(name_answer)
        if name_rows:
            name_fields = [part.strip() for part in name_rows[0].split("|")]
            if len(name_fields) > 4:
                result["as_name"] = name_fields[4]
    return result


_PROVIDERS = {
    "dns": provider_dns,
    "rdns": provider_reverse_dns,
    "whois": provider_whois,
    "ct": provider_certificates,
    "asn": provider_asn,
}


# --- session -------------------------------------------------------------
@dataclass
class ReconEvent:
    """One completed (or failed) provider lookup, ready for the GUI to show."""

    provider: str
    target: AllowedTarget
    data: object
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class ReconSession:
    """Runs recon lookups on background threads and queues their results.

    See the module docstring for the threading contract this follows.
    """

    def __init__(self, allowlist: AllowList, net=None):
        self.allowlist = allowlist
        self._net = net or recon_net
        self._queue: deque[ReconEvent] = deque()
        self._cancel_event = threading.Event()
        self._lock = threading.Lock()
        self._pending = 0
        self._failed = 0
        self._stopped = False

    def submit(self, value, providers, *, derived_from: AllowedTarget | None = None) -> AllowedTarget:
        """Authorize `value` and start one worker thread per provider.

        Raises TargetNotAllowed synchronously if the target is not authorized
        — before any thread exists — so the GUI can show that immediately,
        the same contract CaptureSession.start() uses for socket errors.
        """
        if self._stopped:
            raise ReconSessionStopped("this session was already stopped")
        target = self.allowlist.authorize(value, derived_from=derived_from)

        unknown = [name for name in providers if name not in _PROVIDERS]
        if unknown:
            raise ReconProviderError(f"unknown provider(s): {', '.join(unknown)}")

        with self._lock:
            self._pending += len(providers)
        for provider_name in providers:
            thread = threading.Thread(
                target=self._run_provider, args=(provider_name, target), daemon=True)
            thread.start()
        return target

    def _run_provider(self, provider_name: str, target: AllowedTarget) -> None:
        """Runs on a worker thread. Must not touch Qt — see the module docstring."""
        try:
            data = _PROVIDERS[provider_name](target, self._net, self._cancel_event)
            error = None
        except ReconCancelled:
            with self._lock:
                self._pending -= 1
            return  # cancelled work produces no event at all
        except Exception as exc:  # provider/transport failures surface to the UI
            data = None
            error = str(exc)

        if not self._cancel_event.is_set():
            self._queue.append(ReconEvent(provider_name, target, data, error))
        with self._lock:
            self._pending -= 1
            if error is not None:
                self._failed += 1

    def drain(self) -> list[ReconEvent]:
        """Pop everything queued so far. Called from the GUI thread."""
        drained = []
        while True:
            try:
                drained.append(self._queue.popleft())
            except IndexError:
                break
        return drained

    @property
    def pending_count(self) -> int:
        with self._lock:
            return self._pending

    @property
    def failed_count(self) -> int:
        with self._lock:
            return self._failed

    def is_idle(self) -> bool:
        return self.pending_count == 0

    def stop(self) -> None:
        """Cancel in-flight and pending work. Safe to call repeatedly.

        Does not join worker threads — they are daemons bounded by
        recon_net's per-request timeout, and results that complete after this
        call are discarded in _run_provider rather than delivered.
        """
        self._stopped = True
        self._cancel_event.set()
