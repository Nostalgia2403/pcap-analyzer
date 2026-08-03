#!/usr/bin/env python3
"""PreToolUse hook: PcapView opens no network connections. Keep it that way.

This app reads capture files and a BPF device. Nothing it does requires
reaching out, so a networking import anywhere under pcapview/ is a bug, with no
exception — blocking it at edit time is cheaper than finding it in review.

The smoke test's ast scan is the real enforcement (it sees function-body and
importlib forms too); this is the earlier, faster backstop against agent
behavior. tests/ is deliberately out of scope: fake sockets are built from real
ones.

Exit 2 = block the tool call, stderr shown to Claude.

(Recon — the one feature that legitimately needed egress — now lives in its own
repo, ~/reconview, which is what lets this rule be absolute here. It had a
sanctioned exempt module; this does not.)
"""

import json
import os
import re
import sys

_NETWORK_IMPORT_RE = re.compile(
    r"^\s*(?:import\s+(?:urllib|socket|ssl|http\.client|requests)"
    r"|from\s+(?:urllib|socket|ssl|http\.client|requests)[\w.]*\s+import)",
    re.MULTILINE,
)


def _check_edit(tool_input, abspath):
    parts = abspath.split(os.sep)
    if "pcapview" not in parts:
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
                f"networking library. PcapView is a passive local viewer that "
                f"opens no network connections at all, and tests/test_smoke.py "
                f"fails on any such import under pcapview/ — there is no exempt "
                f"module. If what you are adding genuinely needs egress, it does "
                f"not belong in this repo; see ~/reconview for how that boundary "
                f"is built.",
                file=sys.stderr,
            )
            return 2
    return 0


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    tool_input = payload.get("tool_input") or {}
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not path:
        return 0
    project = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or ""
    abspath = os.path.abspath(path if os.path.isabs(path) else os.path.join(project, path))
    return _check_edit(tool_input, abspath)


if __name__ == "__main__":
    sys.exit(main())
