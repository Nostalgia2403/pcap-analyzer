"""Hex dump pane: classic offset / hex / ASCII view of the raw packet bytes."""

from __future__ import annotations

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QPlainTextEdit


def format_hex_dump(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hex_parts = [f"{b:02x}" for b in chunk]
        # extra gap between the two 8-byte halves, like Wireshark
        hex_str = " ".join(hex_parts[:8]) + "  " + " ".join(hex_parts[8:])
        ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_str:<49} {ascii_str}")
    return "\n".join(lines)


class HexView(QPlainTextEdit):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        font = QFont("Menlo")
        font.setStyleHint(QFont.Monospace)
        font.setPointSize(11)
        self.setFont(font)
        self.setLineWrapMode(QPlainTextEdit.NoWrap)

    def show_bytes(self, data: bytes | None):
        self.setPlainText(format_hex_dump(data) if data else "")
