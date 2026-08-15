"""Table model for the packet list pane."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QBrush, QColor

from .columns import ColumnSpec, DEFAULT_LAYOUT, resolve_layout
from .dissector import PacketRecord

# Wireshark-ish light row tints.
_PROTO_COLORS = {
    "HTTP": QColor("#e4ffc7"),
    "DNS": QColor("#daeeff"),
    "TCP": QColor("#e7e6ff"),
    "UDP": QColor("#d9f4ff"),
    "IPv6": QColor("#fff3d6"),
    "ICMP": QColor("#fce0ff"),
    "ARP": QColor("#faf0d7"),
}
# TLS rows carry a version suffix ("TLSv1.2"), and SSLv3 is the same family.
_TLS_COLOR = QColor("#dcf2e8")


def proto_color(protocol: str) -> QColor | None:
    """Row tint for a protocol, or None to leave the palette alone."""
    if protocol.startswith(("TLS", "SSL")):
        return _TLS_COLOR
    return _PROTO_COLORS.get(protocol)


class PacketTableModel(QAbstractTableModel):
    def __init__(self, parent=None, columns: list[ColumnSpec] | None = None):
        super().__init__(parent)
        self._records: list[PacketRecord] = []
        self._visible: list[PacketRecord] = []
        self._predicate = None
        self._columns: list[ColumnSpec] = columns or resolve_layout(DEFAULT_LAYOUT)
        self._dark = False

    # --- data loading / filtering -------------------------------------------
    def set_records(self, records: list[PacketRecord]):
        self.beginResetModel()
        self._records = records
        self._apply()
        self.endResetModel()

    def append_records(self, records: list[PacketRecord]):
        """Append newly captured packets without resetting the view.

        Only rows that pass the current display filter become visible, so the
        filter bar behaves the same during live capture as on a loaded file.
        """
        if not records:
            return
        self._records.extend(records)
        if self._predicate is None:
            visible = list(records)
        else:
            visible = [r for r in records if self._predicate(r)]
        if not visible:
            return
        start = len(self._visible)
        self.beginInsertRows(QModelIndex(), start, start + len(visible) - 1)
        self._visible.extend(visible)
        self.endInsertRows()

    def snapshot_packets(self) -> list:
        """A frozen copy of the underlying scapy packets, for saving to disk.

        Copied eagerly so a concurrent append can't mutate the list mid-write.
        """
        return [r.pkt for r in list(self._records)]

    # --- theme --------------------------------------------------------------
    def set_dark(self, dark: bool):
        """Switch row tints between the light and dark sets.

        A single dataChanged over the whole table rather than a model reset:
        the reset would drop the selection (blanking the detail and hex panes),
        and Qt repaints only the viewport either way, so this stays cheap on a
        100k-packet capture.
        """
        if dark == self._dark:
            return
        self._dark = dark
        rows, cols = len(self._visible), len(self._columns)
        if rows and cols:
            self.dataChanged.emit(
                self.index(0, 0), self.index(rows - 1, cols - 1),
                [Qt.BackgroundRole, Qt.ForegroundRole],
            )

    # --- columns ------------------------------------------------------------
    def set_columns(self, columns: list[ColumnSpec]):
        """Replace the visible columns. Resets the model — the header changes
        shape, so there is no smaller signal that covers it."""
        self.beginResetModel()
        self._columns = list(columns)
        self.endResetModel()

    @property
    def columns(self) -> list[ColumnSpec]:
        return list(self._columns)

    def set_filter(self, predicate):
        """predicate: callable(PacketRecord) -> bool, or None to show all."""
        self.beginResetModel()
        self._predicate = predicate
        self._apply()
        self.endResetModel()

    def _apply(self):
        if self._predicate is None:
            self._visible = list(self._records)
        else:
            self._visible = [r for r in self._records if self._predicate(r)]

    def record_at(self, row: int) -> PacketRecord | None:
        if 0 <= row < len(self._visible):
            return self._visible[row]
        return None

    @property
    def all_records(self) -> list[PacketRecord]:
        return self._records

    @property
    def total_count(self) -> int:
        return len(self._records)

    @property
    def visible_count(self) -> int:
        return len(self._visible)

    # --- QAbstractTableModel ------------------------------------------------
    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._visible)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            if 0 <= section < len(self._columns):
                return self._columns[section].title
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        rec = self._visible[index.row()]
        spec = self._columns[index.column()]
        if role == Qt.DisplayRole:
            return spec.extract(rec)
        elif role == Qt.BackgroundRole:
            # No tints under a dark palette yet — returning None hands the row
            # back to the palette, which is readable, where the light tints
            # would not be.
            if self._dark:
                return None
            color = proto_color(rec.protocol)
            return QBrush(color) if color is not None else None
        elif role == Qt.TextAlignmentRole and spec.align_right:
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None

