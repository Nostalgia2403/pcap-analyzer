"""Application theme: follow macOS, or force light/dark.

Two of the three panes already behaved: the detail tree and the hex view are
stock widgets that inherit the application palette, so they have always
followed the system appearance. Only the packet list broke, because its model
returned hardcoded black-on-white. So this module's job is small — supply a
palette, and tell the model which way to lean.

Style choice, and the one visible tradeoff: SYSTEM keeps the native macOS
style, which is what a Mac user expects and what PcapView has always looked
like. LIGHT and DARK switch to Fusion, because the native style renders several
controls from the system appearance and ignores an application palette — Fusion
is the only style that honours a forced palette consistently across all three
panes and the dialogs.
"""

from __future__ import annotations

from PySide6.QtGui import QColor, QPalette

from .prefs import DARK, LIGHT, SYSTEM, THEMES, normalize_theme  # noqa: F401

THEME_LABELS = {SYSTEM: "System", LIGHT: "Light", DARK: "Dark"}

# Remembered before the first forced theme, so SYSTEM can put it back. Read
# from the running app rather than hardcoded to "macos", since PcapView also
# runs from a checkout on whatever style Qt picks.
_native_style: str | None = None

_DARK = {
    "window": "#2b2b2b", "base": "#232323", "alt_base": "#2f2f2f",
    "text": "#e6e6e6", "button": "#353535", "highlight": "#2a6fb5",
    "highlight_text": "#ffffff", "tooltip_base": "#3a3a3a", "disabled": "#7a7a7a",
}
_LIGHT = {
    "window": "#efefef", "base": "#ffffff", "alt_base": "#f6f6f6",
    "text": "#1a1a1a", "button": "#e6e6e6", "highlight": "#3573c8",
    "highlight_text": "#ffffff", "tooltip_base": "#ffffdc", "disabled": "#9a9a9a",
}


def _palette(colors: dict[str, str]) -> QPalette:
    palette = QPalette()
    window = QColor(colors["window"])
    text = QColor(colors["text"])
    disabled = QColor(colors["disabled"])
    palette.setColor(QPalette.Window, window)
    palette.setColor(QPalette.WindowText, text)
    palette.setColor(QPalette.Base, QColor(colors["base"]))
    palette.setColor(QPalette.AlternateBase, QColor(colors["alt_base"]))
    palette.setColor(QPalette.ToolTipBase, QColor(colors["tooltip_base"]))
    palette.setColor(QPalette.ToolTipText, text)
    palette.setColor(QPalette.Text, text)
    palette.setColor(QPalette.Button, QColor(colors["button"]))
    palette.setColor(QPalette.ButtonText, text)
    palette.setColor(QPalette.BrightText, QColor("#ff5555"))
    palette.setColor(QPalette.Link, QColor(colors["highlight"]))
    palette.setColor(QPalette.Highlight, QColor(colors["highlight"]))
    palette.setColor(QPalette.HighlightedText, QColor(colors["highlight_text"]))
    palette.setColor(QPalette.PlaceholderText, disabled)
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        palette.setColor(QPalette.Disabled, role, disabled)
    return palette


def apply_theme(app, theme: str) -> None:
    """Put `app` into the requested theme. Unknown names fall back to SYSTEM."""
    global _native_style
    theme = normalize_theme(theme)
    if _native_style is None:
        _native_style = app.style().objectName()
    if theme == SYSTEM:
        app.setStyle(_native_style)
        # Qt has no "drop the application palette override", so the style's own
        # palette is re-applied instead. Re-read after setStyle: the new style
        # is the one that must supply it.
        app.setPalette(app.style().standardPalette())
    else:
        app.setStyle("Fusion")
        app.setPalette(_palette(_DARK if theme == DARK else _LIGHT))


def is_dark(app, theme: str) -> bool:
    """Whether rows should use dark tints.

    Under SYSTEM this is read from the live palette rather than asked of macOS,
    which keeps it a pure Qt question and means it re-answers itself correctly
    when the OS appearance changes and Qt sends a palette change.
    """
    theme = normalize_theme(theme)
    if theme != SYSTEM:
        return theme == DARK
    return app.palette().color(QPalette.Window).lightnessF() < 0.5
