#!/usr/bin/env python
"""Generate assets/PcapView.icns from code, so the icon is reproducible.

    .venv/bin/python scripts/make_icon.py

Renders the mark at every size macOS asks for into a .iconset directory, then
lets `iconutil` assemble the .icns. Committed output means a normal build does
not need this script — rerun it only when the mark changes.

The mark is a packet list: three stacked rows of differing width over a dark
slate plaque, tinted the way PcapView tints protocol rows. Deliberately only
three rows — at 16x16 anything busier turns to mush.
"""

import os
import subprocess
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QRectF, Qt  # noqa: E402
from PySide6.QtGui import (  # noqa: E402
    QColor,
    QGuiApplication,
    QImage,
    QLinearGradient,
    QPainter,
    QPainterPath,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICONSET = os.path.join(ROOT, "build", "PcapView.iconset")
ICNS = os.path.join(ROOT, "assets", "PcapView.icns")

# (filename, pixel size) — the full set `iconutil` expects.
VARIANTS = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

PLAQUE_TOP = QColor("#2d3b4e")
PLAQUE_BOTTOM = QColor("#1b2430")
ROWS = [
    # (relative width, colour) — mirrors the packet-list row tints.
    (0.78, QColor("#5aa9e6")),   # TCP blue
    (0.60, QColor("#7ed6a5")),   # DNS green
    (0.68, QColor("#f2b544")),   # HTTP amber
]


def render(size: int) -> QImage:
    image = QImage(size, size, QImage.Format_ARGB32_Premultiplied)
    image.fill(Qt.transparent)

    painter = QPainter(image)
    painter.setRenderHint(QPainter.Antialiasing, True)

    # macOS art sits inset from the tile edge rather than bleeding to it.
    margin = size * 0.08
    plaque = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)
    radius = size * 0.22

    gradient = QLinearGradient(plaque.topLeft(), plaque.bottomLeft())
    gradient.setColorAt(0.0, PLAQUE_TOP)
    gradient.setColorAt(1.0, PLAQUE_BOTTOM)

    path = QPainterPath()
    path.addRoundedRect(plaque, radius, radius)
    painter.fillPath(path, gradient)

    # Rows, vertically centred as a group inside the plaque.
    row_height = plaque.height() * 0.13
    gap = plaque.height() * 0.09
    block = len(ROWS) * row_height + (len(ROWS) - 1) * gap
    left = plaque.left() + plaque.width() * 0.16
    usable = plaque.width() * 0.68
    top = plaque.top() + (plaque.height() - block) / 2

    for index, (fraction, colour) in enumerate(ROWS):
        y = top + index * (row_height + gap)
        bar = QRectF(left, y, usable * fraction, row_height)
        bar_path = QPainterPath()
        bar_radius = row_height / 2
        bar_path.addRoundedRect(bar, bar_radius, bar_radius)
        painter.fillPath(bar_path, colour)

    painter.end()
    return image


def main():
    QGuiApplication([])

    os.makedirs(ICONSET, exist_ok=True)
    os.makedirs(os.path.dirname(ICNS), exist_ok=True)

    for name, size in VARIANTS:
        out = os.path.join(ICONSET, name)
        if not render(size).save(out, "PNG"):
            sys.exit(f"failed to write {out}")
        print(f"  {name:<22} {size}x{size}")

    subprocess.run(
        ["iconutil", "--convert", "icns", ICONSET, "--output", ICNS],
        check=True,
    )
    print(f"\nwrote {ICNS} ({os.path.getsize(ICNS) / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
