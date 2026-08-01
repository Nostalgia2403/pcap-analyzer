"""Main window: filter bar over the classic three-pane Wireshark layout."""

from __future__ import annotations

import os
import traceback

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QFont, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
    QFileDialog,
    QAbstractItemView,
    QHeaderView,
)

from scapy.layers.inet import TCP

from .detail_tree import DetailTree
from .dissector import load_pcap
from .filters import FilterError, compile_filter
from .follow_stream import FollowStreamDialog
from .hex_view import HexView
from .packet_model import PacketTableModel


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PcapView")
        self.resize(1200, 800)
        self._current_path = None

        self.model = PacketTableModel(self)

        # --- filter bar -----------------------------------------------------
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(
            "Display filter, e.g.  tcp.port == 443  ·  ip.addr == 10.0.0.1  ·  dns || http"
        )
        self.filter_edit.textChanged.connect(self._validate_filter)
        self.filter_edit.returnPressed.connect(self.apply_filter)
        apply_btn = QPushButton("Apply")
        apply_btn.clicked.connect(self.apply_filter)
        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self.clear_filter)

        filter_row = QWidget()
        row_layout = QHBoxLayout(filter_row)
        row_layout.setContentsMargins(6, 6, 6, 2)
        row_layout.addWidget(self.filter_edit)
        row_layout.addWidget(apply_btn)
        row_layout.addWidget(clear_btn)

        # --- packet list ----------------------------------------------------
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        font = QFont("Menlo")
        font.setStyleHint(QFont.Monospace)
        font.setPointSize(11)
        self.table.setFont(font)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        for col, width in enumerate((60, 100, 220, 220, 80, 70)):
            self.table.setColumnWidth(col, width)
        header.setSectionResizeMode(QHeaderView.Interactive)
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)

        # --- detail + hex panes ---------------------------------------------
        self.detail = DetailTree()
        self.hexview = HexView()

        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.addWidget(self.hexview)
        splitter.setSizes([350, 260, 180])

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(filter_row)
        layout.addWidget(splitter)
        self.setCentralWidget(central)

        # --- menu -----------------------------------------------------------
        open_action = QAction("&Open…", self)
        open_action.setShortcut(QKeySequence.Open)
        open_action.triggered.connect(self._open_dialog)
        file_menu = self.menuBar().addMenu("&File")
        file_menu.addAction(open_action)

        self.statusBar().showMessage("Open a .pcap/.pcapng file to begin (⌘O)")

    # --- file loading -------------------------------------------------------
    def _open_dialog(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open capture file", os.path.expanduser("~"),
            "Capture files (*.pcap *.pcapng *.cap);;All files (*)",
        )
        if path:
            self.open_file(path)

    def open_file(self, path: str):
        try:
            records = load_pcap(path)
        except Exception as exc:  # scapy raises various things on bad files
            QMessageBox.critical(self, "PcapView", f"Could not read {path}:\n{exc}")
            return
        self._current_path = path
        self.model.set_records(records)
        self.detail.show_packet(None)
        self.hexview.show_bytes(None)
        self.setWindowTitle(f"PcapView — {os.path.basename(path)}")
        if self.filter_edit.text().strip():
            self.apply_filter()
        else:
            self._update_status()
        if self.model.visible_count:
            self.table.selectRow(0)

    # --- filtering ----------------------------------------------------------
    def _validate_filter(self, text: str):
        if not text.strip():
            self.filter_edit.setStyleSheet("")
            return
        try:
            compile_filter(text)
            self.filter_edit.setStyleSheet(
                "background-color: #d8f5d0; color: black;"
            )
        except FilterError:
            self.filter_edit.setStyleSheet(
                "background-color: #f5d0d0; color: black;"
            )

    def apply_filter(self):
        text = self.filter_edit.text()
        try:
            predicate = compile_filter(text)
        except FilterError as exc:
            self.statusBar().showMessage(f"Invalid filter: {exc}")
            return
        self.model.set_filter(predicate)
        self._update_status()
        if self.model.visible_count:
            self.table.selectRow(0)
        else:
            self.detail.show_packet(None)
            self.hexview.show_bytes(None)

    def clear_filter(self):
        self.filter_edit.clear()
        self.model.set_filter(None)
        self._update_status()

    def _update_status(self):
        total = self.model.total_count
        shown = self.model.visible_count
        if total == 0:
            self.statusBar().showMessage("No packets loaded")
        elif shown == total:
            self.statusBar().showMessage(f"{total} packets")
        else:
            self.statusBar().showMessage(f"{shown} of {total} packets displayed")

    # --- selection / panes --------------------------------------------------
    def _selected_record(self):
        indexes = self.table.selectionModel().selectedRows()
        if not indexes:
            return None
        return self.model.record_at(indexes[0].row())

    def _selection_changed(self, *_):
        rec = self._selected_record()
        self.detail.show_packet(rec)
        self.hexview.show_bytes(rec.raw if rec else None)

    # --- follow stream ------------------------------------------------------
    def _context_menu(self, pos):
        rec = self.model.record_at(self.table.indexAt(pos).row())
        if rec is None:
            return
        menu = QMenu(self)
        follow = menu.addAction("Follow TCP Stream")
        follow.setEnabled(TCP in rec.pkt)
        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen is follow:
            self.open_follow_stream(rec)

    def open_follow_stream(self, rec):
        dialog = FollowStreamDialog(self.model.all_records, rec, self)
        dialog.show()
        return dialog

    # --- scripted end-to-end check (python main.py --self-test <pcap>) ------
    def run_self_test(self, path: str):
        def step():
            try:
                self.open_file(path)
                assert self.model.total_count > 0, "no packets loaded"

                self.filter_edit.setText("dns")
                self.apply_filter()
                dns_count = self.model.visible_count
                assert 0 < dns_count < self.model.total_count, (
                    f"dns filter looks wrong: {dns_count}/{self.model.total_count}"
                )

                self.filter_edit.setText("http")
                self.apply_filter()
                assert self.model.visible_count > 0, "no HTTP packets after filter"
                rec = self._selected_record()
                assert rec is not None and rec.protocol == "HTTP", "HTTP row not selected"
                assert self.detail.topLevelItemCount() > 1, "detail tree empty"
                assert self.hexview.toPlainText(), "hex view empty"

                dialog = self.open_follow_stream(rec)
                assert dialog.chunk_count >= 2, "stream has too few payload chunks"
                dialog.close()

                self.clear_filter()
                print(f"SELF-TEST PASS ({self.model.total_count} packets, "
                      f"{dns_count} DNS displayed under 'dns' filter)")
                QApplication.exit(0)
            except Exception:
                traceback.print_exc()
                QApplication.exit(1)

        QTimer.singleShot(300, step)
