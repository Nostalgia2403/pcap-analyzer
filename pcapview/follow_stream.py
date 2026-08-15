"""Follow TCP Stream dialog: reconstructed conversation, directions color-coded."""

from __future__ import annotations

import html

from PySide6.QtGui import QFont, QPalette
from PySide6.QtWidgets import QDialog, QTextEdit, QVBoxLayout

from .dissector import PacketRecord
from .stream import CLIENT, reassemble_stream

# Like Wireshark: client red, server blue. The payload is injected as HTML with
# explicit colours, so unlike the rest of the app it cannot inherit the
# palette — the dark pair has to be spelled out or the text goes near-black on
# near-black.
_CLIENT_COLOR = "#a00000"
_SERVER_COLOR = "#0000a0"
_CLIENT_COLOR_DARK = "#ff8a80"
_SERVER_COLOR_DARK = "#82b1ff"


def _printable(data: bytes) -> str:
    text = data.decode("latin-1", errors="replace")
    return "".join(c if c.isprintable() or c in "\r\n\t" else "·" for c in text)


class FollowStreamDialog(QDialog):
    def __init__(self, records: list[PacketRecord], selected: PacketRecord, parent=None):
        super().__init__(parent)
        chunks, client, server = reassemble_stream(records, selected)
        self.chunk_count = len(chunks)

        if client and server:
            self.setWindowTitle(
                f"Follow TCP Stream — {client[0]}:{client[1]} ↔ {server[0]}:{server[1]}"
            )
        else:
            self.setWindowTitle("Follow TCP Stream")
        self.resize(720, 520)

        text = QTextEdit(self)
        text.setReadOnly(True)
        font = QFont("Menlo")
        font.setStyleHint(QFont.Monospace)
        font.setPointSize(11)
        text.setFont(font)

        dark = text.palette().color(QPalette.Base).lightnessF() < 0.5
        client_color = _CLIENT_COLOR_DARK if dark else _CLIENT_COLOR
        server_color = _SERVER_COLOR_DARK if dark else _SERVER_COLOR

        parts = []
        for direction, payload in chunks:
            color = client_color if direction == CLIENT else server_color
            escaped = html.escape(_printable(payload))
            parts.append(
                f'<pre style="margin:0; color:{color}; '
                f'white-space:pre-wrap;">{escaped}</pre>'
            )
        if parts:
            text.setHtml("".join(parts))
        else:
            text.setPlainText("(no payload data in this stream)")

        layout = QVBoxLayout(self)
        layout.addWidget(text)
