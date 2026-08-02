"""Locate bundled data files, whether running from source or from PcapView.app.

Qt-free on purpose — this sits in the same layer as dissector/filters/stream/
capture, and the headless tests depend on that layer never importing PySide6.

PyInstaller sets ``sys._MEIPASS`` to the directory holding the frozen app's
data files; from a source checkout the attribute is absent and we fall back to
the repo root. Callers get a path either way, so there is no frozen/unfrozen
branching at the call site.
"""

from __future__ import annotations

import os
import sys

_SOURCE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resource_path(*parts: str) -> str:
    """Absolute path to a data file shipped with the app.

    >>> resource_path("docs", "capture-setup.md")  # doctest: +SKIP
    '/Users/you/pcap-analyzer/docs/capture-setup.md'
    """
    base = getattr(sys, "_MEIPASS", None) or _SOURCE_ROOT
    return os.path.join(base, *parts)
