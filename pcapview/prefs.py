"""Persisted UI preferences, behind a seam thin enough to fake.

PcapView stores two things between sessions: the packet-list column layout and
the theme choice. Both are small strings, so QSettings (a plist under
~/Library/Preferences on macOS) is enough and needs no path resolution — which
matters, because resources.py only resolves *bundled, read-only* files and has
no notion of a writable directory, frozen or not.

Two rules shape this module:

* It must import cleanly without PySide6. The headless tests assert that, so
  the QSettings import lives inside QtPrefs rather than at module scope.
* Encoding and decoding are pure functions, so the round-trip is testable
  headlessly and a corrupt value degrades to defaults instead of preventing
  launch. Prefs written by a future version will be read by this one.

MemoryPrefs exists so `--self-test` can run against a scratch store: the
scripted check must neither read the user's real layout (which could make it
fail) nor write to it.
"""

from __future__ import annotations

import json
from typing import Protocol

KEY_COLUMNS = "ui/columns"
KEY_THEME = "ui/theme"

# The theme names live here rather than in theme.py because they are the
# vocabulary of the stored `ui/theme` value, and validating them has to work
# without Qt.
SYSTEM = "system"
LIGHT = "light"
DARK = "dark"
THEMES = (SYSTEM, LIGHT, DARK)


class Prefs(Protocol):
    def get(self, key: str, default: str) -> str: ...
    def set(self, key: str, value: str) -> None: ...


class MemoryPrefs:
    """Dict-backed store: used by --self-test and the headless tests."""

    def __init__(self, initial: dict[str, str] | None = None):
        self._values = dict(initial or {})

    def get(self, key: str, default: str) -> str:
        return self._values.get(key, default)

    def set(self, key: str, value: str) -> None:
        self._values[key] = value


class QtPrefs:
    """QSettings-backed store — the real one.

    QSettings resolves its location from the application/organization names set
    in main.py, so this works identically from a checkout and from inside the
    .app bundle.
    """

    def __init__(self):
        from PySide6.QtCore import QSettings  # local: keeps the module Qt-free

        self._settings = QSettings()

    def get(self, key: str, default: str) -> str:
        value = self._settings.value(key, default)
        # QSettings hands back whatever the plist held, which after a manual
        # edit need not be a string.
        return value if isinstance(value, str) else default

    def set(self, key: str, value: str) -> None:
        self._settings.setValue(key, value)


def normalize_theme(value: str) -> str:
    """Coerce a stored theme name to one this build understands.

    Anything unrecognised means "system", which is the safe answer: it hands
    appearance back to macOS rather than locking the user into a theme they
    cannot see well enough to change.
    """
    return value if value in THEMES else SYSTEM


def encode_columns(layout: list[tuple[str, int]]) -> str:
    """Serialize [(column key, width), ...] for storage."""
    return json.dumps([{"key": key, "width": int(width)} for key, width in layout])


def decode_columns(blob: str) -> list[tuple[str, int]]:
    """Parse a stored column layout, returning [] for anything unusable.

    Deliberately total: malformed JSON, a list of the wrong shape, or a
    non-numeric width all mean "no saved layout", which the caller turns into
    the defaults. Entries are validated individually so one bad row does not
    discard a layout the user spent time arranging.
    """
    try:
        parsed = json.loads(blob)
    except (ValueError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []
    layout = []
    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        key = entry.get("key")
        width = entry.get("width")
        if not isinstance(key, str):
            continue
        if not isinstance(width, int) or isinstance(width, bool) or width <= 0:
            width = 0  # 0 means "use the spec's default width"
        layout.append((key, width))
    return layout
