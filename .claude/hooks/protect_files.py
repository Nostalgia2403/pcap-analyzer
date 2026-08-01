#!/usr/bin/env python3
"""PreToolUse hook: block edits to generated/managed files.

Blocks Edit/Write/MultiEdit/NotebookEdit targeting samples/sample.pcap or
anything under .venv/. Exit 2 = block the tool call, stderr shown to Claude.
"""

import json
import os
import sys


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    tool_input = payload.get("tool_input", {})
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not path:
        return 0

    project = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or ""
    abspath = os.path.abspath(path if os.path.isabs(path) else os.path.join(project, path))

    if os.sep + ".venv" + os.sep in abspath or abspath.rstrip(os.sep).endswith(os.sep + ".venv"):
        print("BLOCKED: never edit files under .venv/ — it is a generated "
              "virtualenv. Change requirements.txt and reinstall instead.",
              file=sys.stderr)
        return 2

    if abspath.endswith(os.path.join("samples", "sample.pcap")):
        print("BLOCKED: samples/sample.pcap is generated — never edit it in "
              "place. Modify scripts/make_sample_pcap.py and rerun "
              ".venv/bin/python scripts/make_sample_pcap.py instead.",
              file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
