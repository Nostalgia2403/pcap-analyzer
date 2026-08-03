#!/usr/bin/env python3
"""PreToolUse hook: keep recon egress inside the module that enforces it.

Two backstops against an agent sidestepping the allow-list:
  - Bash: block ad-hoc lookup tools (curl/dig/whois/...) so recon cannot be
    done from the shell, bypassing recon_targets.toml entirely.
  - Edit/Write: block introducing a networking import into any pcapview/ file
    other than recon_net.py, which is the single egress choke point.

This is a backstop against *agent behavior*, not the security control — the
real control is AllowList.authorize() plus the AllowedTarget-only signatures in
pcapview/recon_net.py. Exit 2 = block the tool call, stderr shown to Claude.
"""

import json
import os
import re
import shlex
import sys

# Tools whose whole purpose is querying a remote host about a target. Blocked
# outright: there is no way to tell an authorized lookup from an unauthorized
# one at the shell, so the module — which can tell — has to be the only path.
_LOOKUP_TOOLS = {
    "curl", "wget", "dig", "nslookup", "host", "whois", "nc", "ncat", "netcat",
    "telnet", "openssl",
}

_NETWORK_IMPORT_RE = re.compile(
    r"^\s*(?:import\s+(?:urllib|socket|ssl|http\.client|requests)"
    r"|from\s+(?:urllib|socket|ssl|http\.client|requests)[\w.]*\s+import)",
    re.MULTILINE,
)

_EGRESS_MODULE = "recon_net.py"


def _check_bash(command):
    if not command:
        return 0
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    for index, token in enumerate(tokens):
        name = os.path.basename(token)
        if name not in _LOOKUP_TOOLS:
            continue
        # `openssl` is only a network tool in its s_client/s_time/s_server modes.
        if name == "openssl":
            following = tokens[index + 1] if index + 1 < len(tokens) else ""
            if not following.startswith("s_"):
                continue
        print(
            f"BLOCKED: `{name}` performs a network lookup outside the recon "
            f"allow-list. Recon must go through pcapview/recon.py, which only "
            f"accepts targets present in recon_targets.toml. If you are "
            f"testing recon, use tests/fakes.py:FakeReconTransport instead — "
            f"the test suite reaches zero network by design.",
            file=sys.stderr,
        )
        return 2
    return 0


def _check_edit(tool_input, abspath):
    parts = abspath.split(os.sep)
    if "pcapview" not in parts:
        return 0
    if os.path.basename(abspath) == _EGRESS_MODULE:
        return 0

    # Only inspect what is being written, not the file's existing contents.
    candidates = [
        tool_input.get("content") or "",
        tool_input.get("new_string") or "",
    ]
    for edit in tool_input.get("edits") or []:
        if isinstance(edit, dict):
            candidates.append(edit.get("new_string") or "")

    for text in candidates:
        if _NETWORK_IMPORT_RE.search(text):
            print(
                f"BLOCKED: {os.path.basename(abspath)} may not import a "
                f"networking library. pcapview/{_EGRESS_MODULE} is the single "
                f"egress choke point — that is what makes the recon allow-list "
                f"a real boundary instead of a convention. Add the request "
                f"there, taking an AllowedTarget, and call it from this module. "
                f"See the recon-conventions skill.",
                file=sys.stderr,
            )
            return 2
    return 0


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    tool_name = payload.get("tool_name") or ""
    tool_input = payload.get("tool_input") or {}

    if tool_name == "Bash":
        return _check_bash(tool_input.get("command") or "")

    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not path:
        return 0
    project = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or ""
    abspath = os.path.abspath(path if os.path.isabs(path) else os.path.join(project, path))
    return _check_edit(tool_input, abspath)


if __name__ == "__main__":
    sys.exit(main())
