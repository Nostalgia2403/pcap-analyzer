"""Display-filter language: a small Wireshark-flavored expression parser.

Grammar (recursive descent):
    expr     := or_expr
    or_expr  := and_expr (("||" | "or") and_expr)*
    and_expr := not_expr (("&&" | "and") not_expr)*
    not_expr := ("!" | "not") not_expr | primary
    primary  := "(" expr ")" | FIELD OP VALUE | PROTOCOL

Semantics notes (documented in README):
  - Multi-valued fields (ip.addr, tcp.port) match with "==" if ANY value matches.
  - "!=" means "no value equals" (more intuitive than Wireshark's any-mismatch rule).
  - Comparisons on packets lacking the field are False.

Qt-free by design so headless tests can import it.
"""

from __future__ import annotations

import ipaddress
import re

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from .dissector import PacketRecord, is_http, is_tls, tls_handshake_types, tls_sni


class FilterError(ValueError):
    pass


PROTOCOLS = {
    "eth": lambda r: Ether in r.pkt,
    "ip": lambda r: IP in r.pkt,
    "ipv6": lambda r: IPv6 in r.pkt,
    "tcp": lambda r: TCP in r.pkt,
    "udp": lambda r: UDP in r.pkt,
    "icmp": lambda r: ICMP in r.pkt,
    "arp": lambda r: ARP in r.pkt,
    "dns": lambda r: DNS in r.pkt,
    "http": lambda r: is_http(r.pkt),
    "tls": lambda r: is_tls(r.pkt),
}


def _ip_values(r: PacketRecord, attrs):
    vals = []
    if IP in r.pkt:
        for a in attrs:
            vals.append(getattr(r.pkt[IP], a))
    return vals


def _ipv6_values(r: PacketRecord, attrs):
    vals = []
    if IPv6 in r.pkt:
        for a in attrs:
            vals.append(getattr(r.pkt[IPv6], a))
    return vals


def _tcp_ports(r: PacketRecord, attrs):
    if TCP in r.pkt:
        return [getattr(r.pkt[TCP], a) for a in attrs]
    return []


def _udp_ports(r: PacketRecord, attrs):
    if UDP in r.pkt:
        return [getattr(r.pkt[UDP], a) for a in attrs]
    return []


def _tls_sni_values(r: PacketRecord):
    sni = tls_sni(r.pkt)
    return [sni] if sni else []


# field name -> (kind, accessor). kind: "addr" (IP compare), "num" (int compare)
# or "str" (case-insensitive equality).
FIELDS = {
    "ip.addr": ("addr", lambda r: _ip_values(r, ("src", "dst"))),
    "ip.src": ("addr", lambda r: _ip_values(r, ("src",))),
    "ip.dst": ("addr", lambda r: _ip_values(r, ("dst",))),
    "ipv6.addr": ("addr", lambda r: _ipv6_values(r, ("src", "dst"))),
    "ipv6.src": ("addr", lambda r: _ipv6_values(r, ("src",))),
    "ipv6.dst": ("addr", lambda r: _ipv6_values(r, ("dst",))),
    "tcp.port": ("num", lambda r: _tcp_ports(r, ("sport", "dport"))),
    "tcp.srcport": ("num", lambda r: _tcp_ports(r, ("sport",))),
    "tcp.dstport": ("num", lambda r: _tcp_ports(r, ("dport",))),
    "udp.port": ("num", lambda r: _udp_ports(r, ("sport", "dport"))),
    "udp.srcport": ("num", lambda r: _udp_ports(r, ("sport",))),
    "udp.dstport": ("num", lambda r: _udp_ports(r, ("dport",))),
    "tls.sni": ("str", _tls_sni_values),
    "tls.handshake.type": ("num", lambda r: tls_handshake_types(r.pkt)),
    "frame.len": ("num", lambda r: [r.length]),
}

_NUM_OPS = {
    "==": lambda a, b: a == b,
    "!=": None,  # special-cased: "no value equals"
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
}

_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lparen>\() |
        (?P<rparen>\)) |
        (?P<op>==|!=|>=|<=|>|<) |
        (?P<and>&&) |
        (?P<or>\|\|) |
        (?P<not>!) |
        (?P<word>[A-Za-z0-9_.:\-]+)
    )""",
    re.VERBOSE,
)


def _tokenize(text: str) -> list[tuple[str, str]]:
    tokens = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            rest = text[pos:].strip()
            if not rest:
                break
            raise FilterError(f"Unexpected character at: {rest[:20]!r}")
        pos = m.end()
        kind = m.lastgroup
        value = m.group(kind)
        if kind == "word" and value.lower() in ("and", "or", "not"):
            kind = {"and": "and", "or": "or", "not": "not"}[value.lower()]
        tokens.append((kind, value))
    return tokens


class _Node:
    def eval(self, record: PacketRecord) -> bool:
        raise NotImplementedError


class _Bool(_Node):
    def __init__(self, op, children):
        self.op = op
        self.children = children

    def eval(self, record):
        if self.op == "and":
            return all(c.eval(record) for c in self.children)
        return any(c.eval(record) for c in self.children)


class _Not(_Node):
    def __init__(self, child):
        self.child = child

    def eval(self, record):
        return not self.child.eval(record)


class _Proto(_Node):
    def __init__(self, name):
        self.test = PROTOCOLS[name]

    def eval(self, record):
        return self.test(record)


class _Compare(_Node):
    def __init__(self, field, op, raw_value):
        self.kind, self.accessor = FIELDS[field]
        self.op = op
        if self.kind == "num":
            try:
                self.value = int(raw_value, 0)
            except ValueError:
                raise FilterError(f"{field} needs a numeric value, got {raw_value!r}")
        elif self.kind == "str":
            if op not in ("==", "!="):
                raise FilterError(f"Operator {op} not supported for text field {field}")
            # Hostnames are case-insensitive, so both sides are folded.
            self.value = raw_value.lower()
        else:
            if op not in ("==", "!="):
                raise FilterError(f"Operator {op} not supported for address field {field}")
            try:
                self.value = ipaddress.ip_address(raw_value)
            except ValueError:
                raise FilterError(f"{field} needs an IP address, got {raw_value!r}")

    def _normalized(self, record):
        vals = self.accessor(record)
        if self.kind == "str":
            return [str(v).lower() for v in vals]
        if self.kind == "addr":
            out = []
            for v in vals:
                try:
                    out.append(ipaddress.ip_address(v))
                except ValueError:
                    continue
            return out
        return vals

    def eval(self, record):
        vals = self._normalized(record)
        if not vals:
            return False
        if self.op == "!=":
            return all(v != self.value for v in vals)
        return any(_NUM_OPS[self.op](v, self.value) for v in vals)


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def next(self):
        tok = self.peek()
        self.pos += 1
        return tok

    def expect(self, kind):
        tok_kind, tok_val = self.next()
        if tok_kind != kind:
            raise FilterError(f"Expected {kind}, got {tok_val!r}")
        return tok_val

    def parse(self):
        node = self.or_expr()
        if self.peek()[0] is not None:
            raise FilterError(f"Unexpected trailing input: {self.peek()[1]!r}")
        return node

    def or_expr(self):
        children = [self.and_expr()]
        while self.peek()[0] == "or":
            self.next()
            children.append(self.and_expr())
        return children[0] if len(children) == 1 else _Bool("or", children)

    def and_expr(self):
        children = [self.not_expr()]
        while self.peek()[0] == "and":
            self.next()
            children.append(self.not_expr())
        return children[0] if len(children) == 1 else _Bool("and", children)

    def not_expr(self):
        if self.peek()[0] == "not":
            self.next()
            return _Not(self.not_expr())
        return self.primary()

    def primary(self):
        kind, value = self.peek()
        if kind == "lparen":
            self.next()
            node = self.or_expr()
            self.expect("rparen")
            return node
        if kind == "word":
            self.next()
            if self.peek()[0] == "op":
                if value not in FIELDS:
                    raise FilterError(f"Unknown field: {value!r}")
                _, op = self.next()
                val_kind, val = self.next()
                if val_kind != "word":
                    raise FilterError(f"Expected a value after {op}, got {val!r}")
                return _Compare(value, op, val)
            if value.lower() in PROTOCOLS:
                return _Proto(value.lower())
            raise FilterError(f"Unknown protocol or field: {value!r}")
        raise FilterError(f"Expected an expression, got {value!r}" if value else "Unexpected end of expression")


def compile_filter(text: str):
    """Compile a filter expression into a predicate over PacketRecord.

    Returns None for blank input (meaning: show everything).
    Raises FilterError on invalid syntax.
    """
    text = text.strip()
    if not text:
        return None
    tokens = _tokenize(text)
    if not tokens:
        return None
    node = _Parser(tokens).parse()
    return node.eval
