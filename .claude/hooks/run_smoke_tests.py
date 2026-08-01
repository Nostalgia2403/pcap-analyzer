#!/usr/bin/env python3
"""PostToolUse hook: run the headless smoke tests after edits under pcapview/.

Exit 2 feeds stderr back to Claude so failures are surfaced immediately.
"""

import json
import os
import subprocess
import sys


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    path = payload.get("tool_input", {}).get("file_path", "")
    if not path:
        return 0

    project = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or ""
    abspath = os.path.abspath(path if os.path.isabs(path) else os.path.join(project, path))
    if os.sep + "pcapview" + os.sep not in abspath:
        return 0
    if not project:
        return 0

    python = os.path.join(project, ".venv", "bin", "python")
    tests = os.path.join(project, "tests", "test_smoke.py")
    if not (os.path.exists(python) and os.path.exists(tests)):
        return 0

    proc = subprocess.run(
        [python, tests], cwd=project, capture_output=True, text=True, timeout=120
    )
    if proc.returncode != 0:
        tail = "\n".join((proc.stdout + "\n" + proc.stderr).strip().splitlines()[-25:])
        print(f"Smoke tests FAILED after editing {os.path.basename(abspath)}:\n{tail}",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
