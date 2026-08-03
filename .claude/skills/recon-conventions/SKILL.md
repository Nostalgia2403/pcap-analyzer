---
name: recon-conventions
description: Authorization rules and in-scope/out-of-scope techniques for PcapView's passive recon module (allow-list, egress choke point, one-hop derivation, provider etiquette). Use whenever touching pcapview/recon.py, recon_net.py, recon_targets.py or recon_window.py, or adding a recon data source.
---

# PcapView recon conventions

Recon is the one part of PcapView that makes outbound network requests. It is
authorization-bound: the module must be structurally incapable of running
against a target the user has not explicitly listed. Treat every rule below as
load-bearing, not stylistic.

## 1. Authorization

- Targets come **only** from `recon_targets.toml` (default
  `~/.config/pcapview/recon_targets.toml`, overridable with
  `PCAPVIEW_RECON_TARGETS`). There is no free-text target entry anywhere in
  the UI, and there must never be one — the window offers a `QComboBox`
  populated from the allow-list precisely so a target cannot be typed.
- A missing config file means **zero** authorized targets, not "allow all".
  Absence is a normal state: recon refuses everything and explains how to
  create the file.
- `AllowList.authorize()` is the only way to obtain an `AllowedTarget`, and it
  **raises** `TargetNotAllowed` rather than returning None — a caller that
  forgets to check a result must not end up with a lookup that proceeds.
- Never construct an `AllowedTarget` directly — `_mint()` in
  `recon_targets.py` is the only call site, and `authorize()` is the only
  caller. The proof it carries is an HMAC bound to that target's own fields,
  so it cannot be copied onto a different one: `dataclasses.replace()`,
  `copy`/`deepcopy` and pickle all raise, and a proof lifted from another
  target fails validation. Reaching for `_seal()` or `_SEAL_KEY` outside the
  module is a review failure, and the `recon-reviewer` subagent greps for it.
- **Re-verify at use, not just at construction.** `frozen=True` does not stop
  `object.__setattr__`, so a token's host can be swapped after authorization.
  Every egress point calls `target.verify()` before assembling a URL —
  `https_get_json` for all HTTPS providers, `whois_query` for port 43. A new
  egress path must do the same.

## 2. Egress choke point

- **`pcapview/recon_net.py` is the only module in the repo that may import
  anything that can open a socket.** That is not just `urllib`/`socket`/`ssl`/
  `http`/`requests` but also `PySide6.QtNetwork`, `asyncio`, `subprocess`,
  `webbrowser` and the mail/FTP modules — see `banned_modules` in
  `tests/test_smoke.py`. A smoke-test `ast` scan enforces this recursively over
  `pcapview/`, catching function-body and `importlib`/`__import__` forms; do
  not add a networking import elsewhere and do not weaken the scan.
- Every entry point in `recon_net.py` takes an `AllowedTarget` as its first
  parameter — never a `str`. That is what makes "did we check the allow-list?"
  answerable by the type instead of by review.
- Requests may only reach hosts in `PROVIDER_HOSTS`, checked against the
  assembled URL immediately before the request opens, so a bug that builds the
  wrong URL fails closed.
- **Redirects are never followed.** A provider redirect is egress to a host the
  allow-list never approved.
- Target values are URL-quoted, never string-concatenated into a URL.

## 3. Derivation: one hop, user-triggered

- A resolved IP or a CT-log name may be authorized **one hop** from its parent
  via `authorize(value, derived_from=parent)`. A derived target can never
  derive further.
- **Derivation is never automatic.** A completed lookup must not enqueue
  another. Every follow-up is a user right-clicking a specific row and
  choosing "Look up this IP/name…". Automatic fan-out would hammer free APIs
  and bury the signal — a CT query on a busy domain returns hundreds of names.
- An address does not authorize another address; only a name authorizes the
  addresses it resolves to.

## 4. In scope

DNS records (A/AAAA/CNAME/MX/NS/TXT/SOA) · reverse DNS · RDAP, falling back to
port-43 WHOIS only where a TLD has no RDAP · certificate-transparency history
via crt.sh · ASN/BGP prefix/country/registry via Team Cymru.

All of it is passive: **every provider queries a third-party data source, and
none opens a connection to the target itself.**

## 5. Out of scope — deliberate limits, not gaps

- No port scanning, service probing, banner grabbing or directory brute-force.
- No requests to the target itself.
- No CDN/DDoS-origin-bypass heuristics. CT results include all SANs because
  that is what the log contains; there is no feature whose *purpose* is
  defeating origin protection, and the allow-list bounds everything regardless.
- No credential or API-key handling, and so no passive-DNS-history provider
  (they all require keys). CT issuance dates are the historical view that ships.
- No city-level GeoIP — it needs a keyed provider or a bundled MaxMind database.

## 6. Provider etiquette

crt.sh, rdap.org, Cloudflare DoH and Team Cymru are free community
infrastructure. Politeness lives in `recon_net.py` where it cannot be bypassed:
a descriptive `User-Agent`, a per-host minimum interval with a concurrency cap
of one, `Retry-After`-aware backoff on 429/503 capped at 3 attempts, and no
retry on other 4xx (a 404 from RDAP is an answer, not a failure).

**Each provider's `Accept` header is part of its contract, not boilerplate.**
`cloudflare-dns.com/dns-query` serves RFC 8484 wire format by default and
answers HTTP 400 to `application/json`; only `application/dns-json` selects
the JSON API. RDAP and crt.sh take `application/json`. Pass `accept=` to
`https_get_json` when adding a provider, and check what the service actually
requires — this was a real bug, invisible offline for the reason in §7.

**HTTPS requires a bundled CA trust store.** Neither the frozen app nor a
python.org framework build without `Install Certificates.command` has one, so
`ssl`'s defaults load zero CAs and every HTTPS provider fails while port-43
WHOIS keeps working. `recon_net` builds its context from certifi
(`ca_bundle_path()`) and refuses to send an unverified request. Never
work around a certificate error by relaxing verification.

## 7. Tests reach zero network

- `recon_net`'s HTTPS and WHOIS paths take `opener=` / `connect=` injection
  seams. Tests pass `FakeReconTransport` so the **real** host-allow-list,
  retry, backoff and audit logic runs against canned responses.
- `RefusingTransport` fails the test if called at all — use it to prove a
  denied target produces zero egress attempts.
- **A fake that matches on host alone cannot see a wrong request.**
  `FakeReconTransport` records `headers` per attempt precisely because a bad
  `Accept` passed every offline test while failing against the real service.
  Assert what your provider sends, not just where it sends it.
- Nothing in the suite may make a real request. The one command that does —
  `main.py --recon-live-check`, which verifies the TLS trust store a frozen
  build cannot prove offline — is run by hand, never from a test.
- Redirect points both env vars (`PCAPVIEW_RECON_TARGETS`,
  `PCAPVIEW_RECON_AUDIT_LOG`) into a temp dir so tests never touch the
  developer's real `~/.config`.
- The GUI self-test runs under `env -i` with `cwd=/`, so no recon path may
  depend on the working directory or on `$HOME` existing.

## 8. Verify

Run the `test-runner` subagent (headless tests + `--self-test`), then the
`recon-reviewer` subagent — not `dissector-reviewer` — on the diff. Both must
pass before the change is complete.

**Keep this document in sync with the provider table in `pcapview/recon.py`
and `PROVIDER_HOSTS` in `pcapview/recon_net.py`.**
