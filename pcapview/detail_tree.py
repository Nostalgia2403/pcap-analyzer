"""Detail pane: layered protocol breakdown of the selected packet."""

from __future__ import annotations

from PySide6.QtWidgets import QTreeWidget, QTreeWidgetItem

from .dissector import PacketRecord, build_layer_tree


class DetailTree(QTreeWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setHeaderHidden(True)
        self.setUniformRowHeights(True)

    def show_packet(self, record: PacketRecord | None):
        self.clear()
        if record is None:
            return
        frame = QTreeWidgetItem(
            [f"Frame {record.number}: {record.length} bytes on wire, "
             f"captured at t={record.time:.6f}s"]
        )
        self.addTopLevelItem(frame)
        for layer_name, fields in build_layer_tree(record.pkt):
            top = QTreeWidgetItem([layer_name])
            for field_name, value in fields:
                top.addChild(QTreeWidgetItem([f"{field_name}: {value}"]))
            self.addTopLevelItem(top)
        self.expandAll()
