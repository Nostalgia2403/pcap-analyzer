# Known issues

Findings from the recon egress audit (2026-08-02) that were reviewed and
**deliberately deferred**. None of them lets an unauthorized target be
contacted — that is why they are here rather than fixed. Each says what it
would take to close, so a later pass does not have to re-derive the analysis.

The same audit's fixes (capability-token forgery, the egress import scan, the
WHOIS referral SSRF guard, a crash on derive-after-stop) are already in.

## The derived-name branch in `_authorize_derived` is unreachable

`pcapview/recon_targets.py` — the `kind == "host"` branch of
`_authorize_derived` has never minted a token and cannot. It requires
`parent.entry.subdomains` and `normalized.endswith("." + parent_domain)`, which
is exactly the condition under which `TargetEntry.matches` already matched in
`authorize()`'s loop, taking the early return before derivation is reached.

Consequence: the "derived subdomain refused when the parent disallows
subdomains" check in `tests/test_smoke.py` passes trivially, because no derived
*name* token is ever created. Derived *IP* tokens are real and are covered.

Strictly, unreachable *within one `AllowList` instance*: `_authorize_derived`
consults `parent.entry` and never the current `self.entries`, so deriving
against a different allow-list than the parent was authorized from can reach
it. Nothing in the app does that — `ReconWindow` reloads and mints fresh
tokens — but a fix should not rely on the branch being dead.

To close: either delete the branch and the test that pretends to cover it, or
decide that a CT-discovered name should carry `is_derived=True` provenance and
reorder `authorize()` so it does. The second is the more useful behaviour and
is entangled with the next item.

## In-scope subdomains reset the hop counter

`pcapview/recon_targets.py` — `example.com → l0.example.com →
l1.l0.example.com → …` chains without bound when the entry sets
`subdomains = true`, every token reporting `is_derived=False` and the flat
`allow-list: example.com (+subdomains)` provenance.

This does **not** escape the allow-list: every such name is inside the entry's
own declared scope, and the deepest name still only authorizes IPs one hop out.
The defect is in the audit trail — `recon-audit.log` cannot reconstruct that a
name was reached through five CT-result clicks rather than typed from the
config.

To close: record the discovery parent separately from the authorization basis,
so provenance can say "in allow-list scope, reached via X" without weakening
the hop limit that the scope already makes redundant.

## Unknown top-level TOML keys are ignored

`pcapview/recon_targets.py` — the loader reads `document.get("target", [])` and
never inspects the other top-level keys, so a file containing `[[targets]]`
(plural) loads as zero entries with no error.

This fails closed and the Recon window's empty-state banner explains that no
targets are configured, so it cannot widen access. But it is the same
silent-typo class that `_ALLOWED_ENTRY_KEYS` exists to catch one level down,
and the user sees "no targets configured" for a file that visibly has one.

To close: reject unknown top-level keys the way entry keys are rejected, naming
the offending key and the expected `target`.

## No minimum-prefix guard on allow-list entries

`pcapview/recon_targets.py` — `cidr = "0.0.0.0/0"` and `cidr = "::/0"` load
successfully and authorize the entire internet. Such an entry is not offered in
the target combo (`selectable_value` returns None for multi-address networks),
but it authorizes every derived IP and enables the packet-list context menu for
every address in a capture.

It is the user's own file and an explicit act, which is the argument for
leaving it. The argument against is that nothing else in the module trusts a
single explicit act that broad.

To close: refuse prefixes wider than some threshold (`/16` was suggested), or
require a non-empty `note` for anything wider than `/24` so the breadth is at
least deliberate and documented. Related nit at the same site: `ip =
"203.0.113.0/24"` is accepted under the `ip` key, so the `ip`/`cidr`
distinction is cosmetic.

## Hex and short IPv4 forms classify as hostnames

`pcapview/recon_targets.py` — `0x7f.0x0.0x0.0x1`, `0177.0.0.1` and `127.1` fall
through `_normalize_ip` (correctly; `ipaddress` refuses them) and then satisfy
`_LABEL_RE` as *hostnames*.

Harmless today: they match no allow-list entry, and the only way one could be
authorized is as a genuine subdomain of an allow-listed apex, where it really
is a DNS name. Noted only because `_looks_like_hostname` in `recon_net.py` goes
to considerable trouble to close exactly this gap for WHOIS referrals, so the
two modules disagree about what an address looks like.

To close: share one "is this numeric in any spelling?" helper between the two
modules, and have `normalize_target` reject rather than reclassify.
