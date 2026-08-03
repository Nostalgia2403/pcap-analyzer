# Recon authorization

PcapView's recon window performs **passive reconnaissance** — DNS, reverse DNS,
RDAP/WHOIS, certificate-transparency history and ASN lookups — against targets
you have explicitly authorized.

> **PcapView will not look up a target you have not listed.** There is no
> free-text target box. The window offers a dropdown built from your
> allow-list file, and every code path that reaches the network requires proof
> that the target came from that file.

## Who this is for

Infrastructure **you own, or have written authorization to assess**. Passive
techniques still create a record, still consult third-party services, and in
many jurisdictions unauthorized reconnaissance against systems you do not
control is unlawful regardless of how gentle the technique is. The allow-list
exists to make "am I authorized for this target?" a decision you make once,
deliberately, in a file you control — rather than a decision you make
accidentally by typing into a box.

## The allow-list file

Create:

```
~/.config/pcapview/recon_targets.toml
```

If the file does not exist, recon is simply disabled — that is the safe
default, not an error. The window shows the expected path and this guide.

```toml
# A domain. subdomains = true also authorizes anything under it
# (api.example.com, www.example.com, ...) and lets certificate-transparency
# search use the wildcard form.
[[target]]
domain = "example.com"
subdomains = true
note = "prod web — authorized 2026-08-02, ticket OPS-1234"

# A domain WITHOUT subdomain authorization. Only the apex is in scope.
[[target]]
domain = "apex-only.example"
note = "apex only — subdomains belong to a different team"

# A single address.
[[target]]
ip = "203.0.113.10"
note = "mail relay I run"

# A range. Any address inside it is authorized. A range is scope, not a
# target you can select — you can't 'resolve' a /24.
[[target]]
cidr = "203.0.113.0/24"
note = "colo range, authorized 2026-08-02"
```

Each `[[target]]` sets **exactly one** of `domain`, `ip` or `cidr`. `note` is
free text and is worth using: it is what you will read in six months when you
are deciding whether an entry is still authorized. Unknown keys are rejected
when the file loads — a typo like `subdomain = true` would otherwise silently
read as false and quietly narrow your scope.

Override the location with `PCAPVIEW_RECON_TARGETS=/path/to/file.toml`.

## What runs, and where it goes

Every lookup queries a **third-party data source**. None of them opens a
connection to the target itself.

| Lookup | Source |
|---|---|
| A/AAAA/CNAME/MX/NS/TXT/SOA | Cloudflare DNS-over-HTTPS |
| Reverse DNS (PTR) | Cloudflare DNS-over-HTTPS |
| Registration data | rdap.org, falling back to port-43 WHOIS only where a TLD has no RDAP |
| Certificate history | crt.sh |
| ASN / BGP prefix / country | Team Cymru (over DNS-over-HTTPS) |

No API keys, no accounts, nothing to configure. These are free community
services, so PcapView identifies itself with a descriptive `User-Agent`, paces
itself to one request at a time per service, and backs off when asked to.

## Following a discovered address or name

A DNS answer gives you addresses; a certificate log gives you names. Those are
inert rows until **you** right-click one and choose *Look up this IP/name…* —
recon never fans out on its own. A CT search on a busy domain can return
hundreds of names, and chasing all of them automatically would be both rude to
the free services involved and useless to read.

Follow-ups are allowed **one hop** from an allow-listed target:

- an address resolved from an authorized name may get reverse DNS, RDAP and ASN
- a certificate name may be resolved if its parent entry set `subdomains = true`
- anything discovered *from a discovered target* is refused

To go further, add the target to `recon_targets.toml` yourself. That is the
point: widening scope is an explicit act.

## The audit log

Every outbound request is appended to:

```
~/.config/pcapview/recon-audit.log
```

One line per request, written *before* the request so a crash still leaves a
trace: timestamp, which service was contacted, which target it was about, and
which allow-list entry authorized it. Responses are never logged.

Override with `PCAPVIEW_RECON_AUDIT_LOG=/path/to/file.log`.

## What recon deliberately does not do

- **No port scanning**, service probing, banner grabbing or brute-forcing.
- **No connections to the target.** Everything is asked of third parties.
- **No CDN-origin-bypass features.** Certificate results list every name in the
  log because that is what the log contains; there is no feature whose purpose
  is defeating origin protection.
- **No credential handling**, and so no passive-DNS-history provider — they all
  require API keys. Certificate issuance dates are the historical view on offer.
- **No city-level geolocation.** ASN, BGP prefix, registry and country only.
