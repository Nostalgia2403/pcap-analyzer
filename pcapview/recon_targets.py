"""Recon target allow-list: the authorization boundary for passive lookups.

Qt-free by design so headless tests can exercise the whole authorization
surface without a GUI.

The contract (see CLAUDE.md):
  - Recon may only ask about targets the user listed in recon_targets.toml.
  - The only way to obtain an AllowedTarget — the token every function in
    recon_net.py demands — is AllowList.authorize(). A bare string cannot
    reach the network by any code path.
  - Identifiers discovered by a lookup (a resolved IP, a name from a CT log)
    may be authorized ONE hop from their parent, and never further.

This module performs no I/O beyond reading the config file. It imports no
networking library, and it must stay that way.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import tomllib
from dataclasses import dataclass, field

CONFIG_ENV_VAR = "PCAPVIEW_RECON_TARGETS"

MAX_HOSTNAME_LEN = 253
MAX_LABEL_LEN = 63

# A target is a hostname or an IP, never a URL. These characters are how a URL,
# a userinfo trick (example.com@evil.com) or a port suffix would smuggle a
# different host past a naive suffix match, so they are refused outright rather
# than stripped — stripping invites disagreement about what was stripped.
_FORBIDDEN_CHARS = set("/@:?#\\%[]<>\"'*,;|&=+ \t\r\n")

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$")

_ALLOWED_ENTRY_KEYS = frozenset({"domain", "ip", "cidr", "subdomains", "note"})

# The authorization proof carried by an AllowedTarget is an HMAC over that
# target's own fields, not a shared sentinel object.
#
# A sentinel is copyable, and that was a real hole: dataclasses.replace() treats
# the proof as just another init field, so replace(target, value="evil.com")
# used to hand back a fully valid token wearing the parent's provenance. Binding
# the proof to the contents means a proof lifted from one target does not
# validate on another, and mutating a field (which frozen=True cannot stop —
# object.__setattr__ goes straight past it) invalidates the proof it carries.
#
# The key is per-process and never leaves this module, so the proof cannot be
# minted anywhere else. It is not a defence against code that is already inside
# the process and determined — nothing in Python is — but it removes every
# *accidental* path, which is what the review procedure depends on.
_SEAL_KEY = secrets.token_bytes(32)


def _seal(value: str, kind: str, entry: "TargetEntry",
          derived_from: "AllowedTarget | None") -> bytes:
    """The authorization proof for one specific (value, kind, entry, parent)."""
    parent = derived_from.value if derived_from is not None else ""
    material = "\x1f".join((value, kind, repr(entry), parent)).encode("utf-8")
    return hmac.new(_SEAL_KEY, material, hashlib.sha256).digest()


class TargetNotAllowed(Exception):
    """A recon lookup was requested for a target that is not authorized."""

    def __init__(self, value, reason: str):
        super().__init__(f"{value!r} is not an authorized recon target: {reason}")
        self.value = value
        self.reason = reason


class ReconConfigError(Exception):
    """The allow-list file exists but could not be understood."""


# --- normalization ----------------------------------------------------------
def _normalize_ip(value: str):
    """Canonical form of an IP literal, or None if it is not one.

    ipaddress does the hard part: it rejects the octal/hex/short forms that
    make 0177.0.0.1 and 2130706433 aliases for localhost, so no separate
    defence against those is needed here.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    # A scope id (fe80::1%en0) names a local interface, which is meaningless
    # for public recon and is the only way a character outside [0-9a-f:.] can
    # reach target.value — from there it would land in an outbound URL and the
    # audit log. Refuse rather than silently strip: a link-local target is not
    # something this tool can look up anyway.
    if getattr(address, "scope_id", None):
        return None
    # ::ffff:203.0.113.10 *is* 203.0.113.10. Folding it to the v4 form means an
    # allow-listed v4 entry matches both spellings; leaving it unfolded would
    # refuse a legitimate target, and matching it against v6 entries would let
    # a v6 CIDR silently authorize v4 space.
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return address


def _normalize_host(value: str) -> str:
    """Canonical (punycode, lowercase, dot-stripped) form of a hostname.

    Raises ValueError with a human reason. Unicode is folded to punycode so
    that a homoglyph domain and a real one are compared in the only encoding
    where they are visibly different.
    """
    if not value:
        raise ValueError("empty target")
    bad = sorted(_FORBIDDEN_CHARS.intersection(value))
    if bad:
        raise ValueError(f"not a bare hostname (contains {''.join(bad)!r})")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("contains control characters")

    host = value.lower()
    if host.endswith("."):
        host = host[:-1]  # one trailing root dot is legal; a second is not

    if host.isascii():
        encoded = host
    else:
        try:
            encoded = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise ValueError(f"not a valid international hostname ({exc})") from exc
        try:
            if encoded.encode("ascii").decode("idna") != host:
                raise ValueError("hostname does not survive punycode round-trip")
        except (UnicodeError, ValueError) as exc:
            raise ValueError(f"hostname does not survive punycode round-trip ({exc})") from exc

    if len(encoded) > MAX_HOSTNAME_LEN:
        raise ValueError(f"longer than {MAX_HOSTNAME_LEN} characters")
    labels = encoded.split(".")
    if len(labels) < 2:
        raise ValueError("not a fully qualified domain name")
    for label in labels:
        if not label:
            raise ValueError("empty label (consecutive or leading dots)")
        if len(label) > MAX_LABEL_LEN:
            raise ValueError(f"label {label!r} longer than {MAX_LABEL_LEN} characters")
        if not _LABEL_RE.match(label):
            raise ValueError(f"label {label!r} is not a valid DNS label")
    return encoded


def normalize_target(value) -> tuple[str, str]:
    """Classify and canonicalize a target: ("ip"|"host", normalized).

    Raises ValueError when the input is not a usable hostname or IP literal.
    """
    if not isinstance(value, str):
        raise ValueError("target must be a string")
    stripped = value.strip()
    address = _normalize_ip(stripped)
    if address is not None:
        return "ip", str(address)
    return "host", _normalize_host(stripped)


# --- allow-list entries -----------------------------------------------------
@dataclass(frozen=True)
class TargetEntry:
    """One [[target]] block from recon_targets.toml."""

    domain: str | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    subdomains: bool = False
    note: str = ""

    @property
    def label(self) -> str:
        """How this entry is named in the UI and the audit log."""
        if self.domain:
            return f"{self.domain}{' (+subdomains)' if self.subdomains else ''}"
        return str(self.network)

    @property
    def selectable_value(self) -> str | None:
        """The target a user can pick directly, or None for a range.

        A /24 authorizes lookups on the addresses inside it but is not itself
        something you can resolve, so it is offered as scope, never as a target.
        """
        if self.domain:
            return self.domain
        network = self.network
        if network is not None and network.num_addresses == 1:
            return str(network.network_address)
        return None

    def matches(self, kind: str, value: str) -> bool:
        if kind == "host":
            if not self.domain:
                return False
            if value == self.domain:
                return True
            # The leading dot is the entire defence against
            # example.com.evil.com matching an entry for example.com.
            return self.subdomains and value.endswith("." + self.domain)
        if self.network is None:
            return False
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return address.version == self.network.version and address in self.network


@dataclass(frozen=True)
class AllowedTarget:
    """Proof that a target is authorized. Only AllowList.authorize() mints one.

    Every entry point in recon_net.py takes one of these instead of a string,
    so "did we check the allow-list?" is answered by the type, not by review.
    """

    value: str
    kind: str
    entry: TargetEntry
    derived_from: "AllowedTarget | None" = None
    seal: bytes | None = field(default=None, repr=False, compare=False,
                               kw_only=True)

    def __post_init__(self):
        if not self._seal_matches():
            raise TypeError(
                "AllowedTarget cannot be constructed directly — "
                "obtain one from AllowList.authorize()"
            )

    def _seal_matches(self) -> bool:
        if not isinstance(self.seal, bytes):
            return False
        return hmac.compare_digest(
            self.seal, _seal(self.value, self.kind, self.entry, self.derived_from))

    def verify(self) -> "AllowedTarget":
        """Re-check the proof at the moment of use, and return self.

        Construction-time checking alone is not enough: object.__setattr__
        walks straight past frozen=True, so a token authorized for one host
        could have its value swapped afterwards and still be the same object
        recon_net reads at request time. Every egress point calls this, which
        turns that swap from an undetectable substitution into a refusal.

        The parent chain is verified too — a derived target's proof covers its
        parent's value, so tampering anywhere in the chain surfaces here.
        """
        if not self._seal_matches():
            raise TargetNotAllowed(
                self.value,
                "authorization proof does not match this target — it was "
                "modified after being authorized")
        if self.derived_from is not None:
            if self.derived_from is self:
                raise TargetNotAllowed(
                    self.value, "authorization chain is cyclic")
            self.derived_from.verify()
        return self

    # dataclasses.replace() on 3.13+ routes through __replace__; on 3.12 it
    # calls the constructor, where the copied proof no longer matches the
    # changed fields. Both paths refuse — this one with a better message.
    def __replace__(self, **changes):
        raise TypeError(
            "AllowedTarget does not support dataclasses.replace() — "
            "authorize the new value through AllowList.authorize()")

    # Pickle and copy would otherwise rebuild the object without __post_init__,
    # reproducing a valid proof for free.
    def __reduce__(self):
        raise TypeError("AllowedTarget cannot be pickled")

    def __copy__(self):
        raise TypeError("AllowedTarget cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("AllowedTarget cannot be copied")

    @property
    def is_derived(self) -> bool:
        return self.derived_from is not None

    @property
    def provenance(self) -> str:
        """Why this target was permitted, for the UI and the audit log."""
        if self.derived_from is None:
            return f"allow-list: {self.entry.label}"
        return f"derived from {self.derived_from.value} [{self.entry.label}]"


def _mint(value: str, kind: str, entry: TargetEntry,
          parent: AllowedTarget | None) -> AllowedTarget:
    """The only place an AllowedTarget is ever constructed.

    Private, and called from nowhere but AllowList.authorize()/
    _authorize_derived — so "was the allow-list consulted?" has exactly one
    answer per token, and grepping `_mint(` finds every authorization in the
    codebase.
    """
    return AllowedTarget(value, kind, entry, parent,
                         seal=_seal(value, kind, entry, parent))


# --- the allow-list ---------------------------------------------------------
class AllowList:
    """The set of targets the user has authorized, loaded from TOML."""

    def __init__(self, entries, path: str, exists: bool = True):
        self.entries = tuple(entries)
        self.path = path
        self.exists = exists

    def __len__(self) -> int:
        return len(self.entries)

    def selectable_targets(self) -> list[tuple[str, str]]:
        """(value, description) for every entry a user can look up directly."""
        targets = []
        for entry in self.entries:
            value = entry.selectable_value
            if value is None:
                continue
            description = f"{value} — {entry.note}" if entry.note else value
            targets.append((value, description))
        return targets

    def match(self, value) -> TargetEntry | None:
        """The entry authorizing this target, or None. Never raises."""
        try:
            kind, normalized = normalize_target(value)
        except ValueError:
            return None
        for entry in self.entries:
            if entry.matches(kind, normalized):
                return entry
        return None

    def is_allowed(self, value) -> bool:
        """True if a direct lookup of this target is authorized.

        Used to enable/disable UI affordances. The authoritative check is
        authorize(), which is what actually gates the network.
        """
        return self.match(value) is not None

    def authorize(self, value, derived_from: AllowedTarget | None = None) -> AllowedTarget:
        """Mint an AllowedTarget, or raise TargetNotAllowed explaining why not.

        Raising rather than returning None is deliberate: a caller that forgets
        to check a return value must not end up with a lookup that silently
        proceeds.
        """
        try:
            kind, normalized = normalize_target(value)
        except ValueError as exc:
            raise TargetNotAllowed(value, str(exc)) from exc

        entry = None
        for candidate in self.entries:
            if candidate.matches(kind, normalized):
                entry = candidate
                break

        if entry is not None:
            # An explicitly listed target is direct even when reached from a
            # lookup, so it keeps its own entry and can derive further.
            return _mint(normalized, kind, entry, None)

        if derived_from is None:
            if not self.exists:
                raise TargetNotAllowed(
                    value, f"no allow-list at {self.path} — recon is disabled "
                           f"until you create it")
            raise TargetNotAllowed(value, "no allow-list entry matches")

        return self._authorize_derived(value, kind, normalized, derived_from)

    def _authorize_derived(self, value, kind, normalized, parent) -> AllowedTarget:
        """One hop from an authorized parent, and no further.

        The hop limit is what stops a lookup chain from walking off the user's
        infrastructure: a CDN address resolved from an authorized domain is
        that domain's hosting, but the hundred other domains sharing that
        address are not the user's to ask about.
        """
        if parent.derived_from is not None:
            raise TargetNotAllowed(
                value, f"derived from {parent.value}, which is itself derived — "
                       f"derivation is one hop only")

        if kind == "ip":
            if parent.kind != "host":
                raise TargetNotAllowed(
                    value, f"{parent.value} is an address, not a name — an "
                           f"address does not authorize another address")
            return _mint(normalized, kind, parent.entry, parent)

        parent_domain = parent.entry.domain
        if not parent_domain or not parent.entry.subdomains:
            raise TargetNotAllowed(
                value, f"the entry for {parent.entry.label} does not set "
                       f"subdomains = true")
        if not normalized.endswith("." + parent_domain):
            raise TargetNotAllowed(
                value, f"not a subdomain of {parent_domain}")
        return _mint(normalized, kind, parent.entry, parent)


# --- loading ----------------------------------------------------------------
def config_path() -> str:
    """Where the allow-list lives.

    PCAPVIEW_RECON_TARGETS overrides it so tests and the scripted GUI self-test
    can supply their own file without touching the user's.
    """
    override = os.environ.get(CONFIG_ENV_VAR)
    if override:
        return os.path.abspath(os.path.expanduser(override))
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
        os.path.expanduser("~"), ".config")
    return os.path.join(base, "pcapview", "recon_targets.toml")


def _entry_from_table(table, index: int) -> TargetEntry:
    if not isinstance(table, dict):
        raise ReconConfigError(f"[[target]] #{index} is not a table")

    unknown = sorted(set(table) - _ALLOWED_ENTRY_KEYS)
    if unknown:
        # A typo like `subdomain = true` would otherwise read as "false" and
        # quietly narrow the allow-list, which the user would experience as an
        # unexplained refusal. Better to fail loudly at load time.
        raise ReconConfigError(
            f"[[target]] #{index} has unknown key(s) {', '.join(unknown)}; "
            f"expected any of {', '.join(sorted(_ALLOWED_ENTRY_KEYS))}")

    kinds = [key for key in ("domain", "ip", "cidr") if key in table]
    if len(kinds) != 1:
        raise ReconConfigError(
            f"[[target]] #{index} must set exactly one of domain, ip or cidr "
            f"(got {', '.join(kinds) or 'none'})")

    subdomains = table.get("subdomains", False)
    if not isinstance(subdomains, bool):
        raise ReconConfigError(f"[[target]] #{index}: subdomains must be true or false")
    note = table.get("note", "")
    if not isinstance(note, str):
        raise ReconConfigError(f"[[target]] #{index}: note must be a string")

    kind = kinds[0]
    if kind == "domain":
        try:
            domain = _normalize_host(str(table["domain"]).strip().lower())
        except ValueError as exc:
            raise ReconConfigError(f"[[target]] #{index}: {exc}") from exc
        return TargetEntry(domain=domain, subdomains=subdomains, note=note)

    if subdomains:
        raise ReconConfigError(
            f"[[target]] #{index}: subdomains applies to domain entries only")
    raw = str(table[kind]).strip()
    try:
        network = ipaddress.ip_network(raw, strict=True)
    except ValueError as exc:
        raise ReconConfigError(f"[[target]] #{index}: {exc}") from exc
    return TargetEntry(network=network, note=note)


def load_allow_list(path: str | None = None) -> AllowList:
    """Read the allow-list. A missing file means zero authorized targets.

    Absence is not an error: recon simply refuses everything and the window
    explains how to create the file. That default is what keeps the app (and
    the scripted self-test, which runs with a bare environment) safe on a
    machine that has never been configured for recon.
    """
    resolved = path or config_path()
    try:
        with open(resolved, "rb") as handle:
            document = tomllib.load(handle)
    except FileNotFoundError:
        return AllowList([], resolved, exists=False)
    except OSError as exc:
        raise ReconConfigError(f"cannot read {resolved}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ReconConfigError(f"{resolved} is not valid TOML: {exc}") from exc

    raw_targets = document.get("target", [])
    if not isinstance(raw_targets, list):
        raise ReconConfigError(f"{resolved}: 'target' must be a list of [[target]] tables")

    entries = [_entry_from_table(table, index)
               for index, table in enumerate(raw_targets, start=1)]
    return AllowList(entries, resolved, exists=True)
