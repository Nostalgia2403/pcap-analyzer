"""Table model for the packet list pane."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QBrush, QColor

from .colorrules import RULES, colors_for, rule_index_for
from .columns import ColumnSpec, DEFAULT_LAYOUT, resolve_layout
from .dissector import PacketRecord

# Every rule's brushes, both themes, built once. Painting is the hot path — a
# scroll asks for these thousands of times a second — and QColor/QBrush
# construction there would be pure waste.
_BRUSHES = {
    (index, dark): tuple(QBrush(QColor(c)) for c in colors_for(index, dark))
    for index in range(len(RULES))
    for dark in (False, True)
}


class PacketTableModel(QAbstractTableModel):
    def __init__(self, parent=None, columns: list[ColumnSpec] | None = None):
        super().__init__(parent)
        self._records: list[PacketRecord] = []
        self._visible: list[PacketRecord] = []
        self._predicate = None
        self._columns: list[ColumnSpec] = columns or resolve_layout(DEFAULT_LAYOUT)
        self._dark = False
        # packet number -> rule index, filled lazily as rows are painted. The
        # cached value is the *rule*, not a colour, so switching theme reuses
        # the whole cache instead of re-evaluating every rule.
        self._rule_cache: dict[int, int] = {}

    # --- data loading / filtering -------------------------------------------
    def set_records(self, records: list[PacketRecord]):
        self.beginResetModel()
        self._records = records
        # Packet numbers restart at 1 for a new file or capture, so entries
        # from the previous one would collide. (set_filter deliberately does
        # not clear: filtering changes which records are shown, never what
        # colour a record is.)
        self._rule_cache.clear()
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
            brushes = _BRUSHES.get((self._rule_index(rec), self._dark))
            return brushes[0] if brushes else None
        elif role == Qt.ForegroundRole:
            # Paired with the background above, never set alone — an unmatched
            # row returns None here so the palette keeps it readable in both
            # themes. Forcing a colour unconditionally is what broke dark mode.
            brushes = _BRUSHES.get((self._rule_index(rec), self._dark))
            return brushes[1] if brushes else None
        elif role == Qt.TextAlignmentRole and spec.align_right:
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None

    def _rule_index(self, rec: PacketRecord) -> int:
        index = self._rule_cache.get(rec.number)
        if index is None:
            index = rule_index_for(rec)
            self._rule_cache[rec.number] = index
        return index
