"""Main window: filter bar over the classic three-pane Wireshark layout."""

from __future__ import annotations

import os
import tempfile
import traceback

from PySide6.QtCore import QEvent, Qt, QTimer, QUrl
from PySide6.QtGui import (
    QAction,
    QActionGroup,
    QDesktopServices,
    QFont,
    QKeySequence,
)
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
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
from scapy.utils import wrpcap

from .capture import (
    CaptureError,
    CaptureSession,
    have_capture_permission,
    list_interfaces,
)
from .columns import COLUMN_SPECS, DEFAULT_LAYOUT, resolve_layout
from .detail_tree import DetailTree
from .dissector import PacketRecord, dissect_packet, load_pcap
from .filters import FilterError, compile_filter
from .follow_stream import FollowStreamDialog
from .hex_view import HexView
from .packet_model import PacketTableModel
from .prefs import (
    KEY_COLUMNS,
    KEY_THEME,
    QtPrefs,
    decode_columns,
    encode_columns,
    normalize_theme,
)
from .resources import resource_path
from .theme import SYSTEM, THEME_LABELS, THEMES, apply_theme, is_dark

DRAIN_INTERVAL_MS = 100

CAPTURE_SETUP_DOC = ("docs", "capture-setup.md")

PERMISSION_HELP = (
    "PcapView cannot open the capture device.\n\n"
    "Live capture on macOS needs read/write access to /dev/bpf*, which is "
    "restricted to root by default. The standard fix is ChmodBPF — a one-time "
    "setup that grants your user account access.\n\n"
    "The capture setup guide has the exact steps — open it with the button "
    "below.\n\n"
    "PcapView will not change system permissions itself — you run that setup."
)


def open_capture_setup_doc() -> str | None:
    """Open the ChmodBPF setup guide in the user's default viewer.

    Works from a source checkout and from inside the .app, since resource_path
    resolves both. Returns None on success, or a message explaining what went
    wrong — the two failures need different wording, because "missing from the
    build" and "nothing registered to open .md" send the user to different
    places, and inside a .app they cannot guess where the file lives.
    """
    path = resource_path(*CAPTURE_SETUP_DOC)
    if not os.path.exists(path):
        return f"The setup guide is missing from this build.\n\nExpected at:\n{path}"
    if not QDesktopServices.openUrl(QUrl.fromLocalFile(path)):
        return ("No application is registered to open Markdown files.\n\n"
                f"You can read the guide directly at:\n{path}")
    return None


class MainWindow(QMainWindow):
    def __init__(self, prefs=None):
        super().__init__()
        self.setWindowTitle("PcapView")
        self.resize(1200, 800)
        self._current_path = None
        # Injected by --self-test so the scripted run neither reads the user's
        # saved layout (which could make it fail) nor overwrites it.
        self.prefs = prefs if prefs is not None else QtPrefs()

        self._theme = normalize_theme(self.prefs.get(KEY_THEME, ""))

        saved_columns = decode_columns(self.prefs.get(KEY_COLUMNS, ""))
        self._column_widths = {key: width for key, width in saved_columns if width}
        self.model = PacketTableModel(
            self, columns=resolve_layout(key for key, _ in saved_columns)
        )
        # Set while *we* are rearranging the header. moveSection re-emits
        # sectionMoved and setColumnWidth re-emits sectionResized, so without
        # this the reorder handler recurses and every restore looks like a
        # user edit worth persisting.
        self._suspend_columns = False

        # live capture state
        self.session: CaptureSession | None = None
        self._capture_base_time: float | None = None
        self._live_number = 0
        self.capture_timer = QTimer(self)
        self.capture_timer.setInterval(DRAIN_INTERVAL_MS)
        self.capture_timer.timeout.connect(self._drain_capture)

        # --- capture bar (BPF capture filter — applied while capturing) -----
        self.iface_combo = QComboBox()
        for name, description in list_interfaces():
            self.iface_combo.addItem(description, name)
        self.iface_combo.setToolTip("Network interface to capture from")

        self.capture_filter_edit = QLineEdit()
        self.capture_filter_edit.setPlaceholderText(
            "Capture filter (BPF), e.g.  tcp port 443  ·  udp port 53  ·  host 10.0.0.1"
        )
        self.capture_filter_edit.setToolTip(
            "BPF / libpcap syntax. Applied by the kernel at capture time — "
            "packets that don't match are never captured.\n"
            "This is a different language from the display filter below."
        )
        self.capture_button = QPushButton("Start Capture")
        self.capture_button.clicked.connect(self._toggle_capture)

        capture_row = QWidget()
        capture_layout = QHBoxLayout(capture_row)
        capture_layout.setContentsMargins(6, 6, 6, 2)
        capture_layout.addWidget(QLabel("Interface:"))
        capture_layout.addWidget(self.iface_combo, 1)
        capture_layout.addWidget(QLabel("Capture filter (BPF):"))
        capture_layout.addWidget(self.capture_filter_edit, 2)
        capture_layout.addWidget(self.capture_button)

        separator = QFrame()
        separator.setFrameShape(QFrame.HLine)
        separator.setFrameShadow(QFrame.Sunken)

        # --- filter bar -----------------------------------------------------
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(
            "Display filter, e.g.  tcp.port == 443  ·  ip.addr == 10.0.0.1  ·  dns || http"
        )
        self.filter_edit.setToolTip(
            "PcapView display-filter syntax. Applied after capture — hides "
            "packets from the list without discarding them.\n"
            "This is a different language from the BPF capture filter above."
        )
        self.filter_edit.textChanged.connect(self._validate_filter)
        self.filter_edit.returnPressed.connect(self.apply_filter)
        apply_btn = QPushButton("Apply")
        apply_btn.clicked.connect(self.apply_filter)
        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self.clear_filter)

        filter_row = QWidget()
        row_layout = QHBoxLayout(filter_row)
        row_layout.setContentsMargins(6, 2, 6, 4)
        row_layout.addWidget(QLabel("Display filter:"))
        row_layout.addWidget(self.filter_edit, 1)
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
        header.setSectionResizeMode(QHeaderView.Interactive)
        header.setSectionsMovable(True)
        header.setContextMenuPolicy(Qt.CustomContextMenu)
        header.customContextMenuRequested.connect(self._column_menu)
        header.sectionMoved.connect(self._section_moved)
        header.sectionResized.connect(self._section_resized)
        self._apply_column_widths()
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
        layout.addWidget(capture_row)
        layout.addWidget(separator)
        layout.addWidget(filter_row)
        layout.addWidget(splitter)
        self.setCentralWidget(central)

        # --- menu -----------------------------------------------------------
        open_action = QAction("&Open…", self)
        open_action.setShortcut(QKeySequence.Open)
        open_action.triggered.connect(self._open_dialog)
        self.save_action = QAction("&Save Capture As…", self)
        self.save_action.setShortcut(QKeySequence.SaveAs)
        self.save_action.triggered.connect(self._save_dialog)
        self.save_action.setEnabled(False)
        file_menu = self.menuBar().addMenu("&File")
        file_menu.addAction(open_action)
        file_menu.addAction(self.save_action)

        view_menu = self.menuBar().addMenu("&View")
        # Mirrors the header's right-click menu, so the feature is findable
        # without knowing to right-click. Rebuilt on show — the check marks
        # track the current layout.
        self.columns_menu = view_menu.addMenu("&Columns")
        self.columns_menu.aboutToShow.connect(self._refresh_columns_menu)
        self._refresh_columns_menu()

        view_menu.addSeparator()
        appearance_menu = view_menu.addMenu("&Appearance")
        self._theme_group = QActionGroup(self)
        self._theme_group.setExclusive(True)
        self._theme_actions = {}
        for name in THEMES:
            action = QAction(THEME_LABELS[name], self)
            action.setCheckable(True)
            action.setChecked(name == self._theme)
            action.triggered.connect(lambda _checked, t=name: self.set_theme(t))
            self._theme_group.addAction(action)
            appearance_menu.addAction(action)
            self._theme_actions[name] = action

        # Applied last: the filter bar's stylesheet and the row tints both read
        # the resolved theme, so every widget has to exist first.
        self._apply_theme()

        if have_capture_permission():
            self.statusBar().showMessage("Open a .pcap/.pcapng file (⌘O) or start a live capture")
        else:
            self.statusBar().showMessage(
                "Open a .pcap/.pcapng file (⌘O). Live capture needs BPF access — "
                "press Start for setup instructions"
            )

    def _show_permission_help(self, exc):
        """Explain the missing BPF access and offer to open the setup guide."""
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Warning)
        box.setWindowTitle("Capture permission required")
        box.setText(f"{PERMISSION_HELP}\n\nDetail: {exc}")
        guide_button = box.addButton("Open setup guide", QMessageBox.HelpRole)
        box.addButton(QMessageBox.Close)
        box.setDefaultButton(guide_button)
        box.exec()
        if box.clickedButton() is not guide_button:
            return
        problem = open_capture_setup_doc()
        if problem:
            QMessageBox.warning(
                self, "Could not open the setup guide",
                f"{problem}\n\nIn short: the fix is Wireshark's ChmodBPF — "
                "install it, or add your user to the access_bpf group so "
                "/dev/bpf* is readable.",
            )

    # --- theme --------------------------------------------------------------
    def set_theme(self, theme: str):
        self._theme = normalize_theme(theme)
        action = self._theme_actions.get(self._theme)
        if action is not None:
            action.setChecked(True)
        self._apply_theme()
        self.prefs.set(KEY_THEME, self._theme)

    def _apply_theme(self):
        app = QApplication.instance()
        if app is None:
            return
        apply_theme(app, self._theme)
        self._sync_theme_dependents()

    def _sync_theme_dependents(self):
        """Push the resolved light/dark decision into everything that paints
        its own colours rather than inheriting the palette."""
        app = QApplication.instance()
        if app is None:
            return
        self._dark = is_dark(app, self._theme)
        self.model.set_dark(self._dark)
        self._validate_filter(self.filter_edit.text())

    def changeEvent(self, event):
        """Follow the OS appearance while the app is open.

        Only matters on the System theme, where is_dark() is inferred from the
        palette: macOS can flip appearance under a running app, and without
        this the row tints would stay on the old side until a restart.
        """
        super().changeEvent(event)
        # Qt can deliver this while QMainWindow is still constructing, before
        # the attributes below exist.
        if event.type() != QEvent.PaletteChange:
            return
        if getattr(self, "_theme", None) == SYSTEM:
            self._sync_theme_dependents()

    # --- columns ------------------------------------------------------------
    def _apply_column_widths(self):
        for index, spec in enumerate(self.model.columns):
            width = self._column_widths.get(spec.key, spec.width)
            self._suspend_columns = True
            try:
                self.table.setColumnWidth(index, width)
            finally:
                self._suspend_columns = False

    def _save_columns(self):
        layout = [(spec.key, self._column_widths.get(spec.key, spec.width))
                  for spec in self.model.columns]
        self.prefs.set(KEY_COLUMNS, encode_columns(layout))

    def _set_columns(self, keys):
        """Rebuild the packet list around `keys`, keeping the selected row.

        set_columns resets the model, which drops the selection and would
        blank the detail and hex panes — so the row is restored afterwards.
        """
        row = self.table.currentIndex().row()
        self.model.set_columns(resolve_layout(keys))
        self._apply_column_widths()
        if 0 <= row < self.model.visible_count:
            self.table.selectRow(row)
        self._save_columns()

    def _toggle_column(self, key: str, visible: bool):
        keys = [spec.key for spec in self.model.columns]
        if visible and key not in keys:
            keys.append(key)
        elif not visible and key in keys and len(keys) > 1:
            keys.remove(key)
        else:
            return
        self._set_columns(keys)

    def _reset_columns(self):
        self._column_widths.clear()
        self._set_columns(DEFAULT_LAYOUT)

    def _build_column_menu(self, menu):
        visible = [spec.key for spec in self.model.columns]
        for key, spec in COLUMN_SPECS.items():
            action = menu.addAction(spec.title)
            action.setCheckable(True)
            action.setChecked(key in visible)
            # Hiding the last column would leave no header left to right-click.
            action.setEnabled(key not in visible or len(visible) > 1)
            action.triggered.connect(
                lambda checked, k=key: self._toggle_column(k, checked)
            )
        menu.addSeparator()
        menu.addAction("Reset to Defaults").triggered.connect(self._reset_columns)

    def _column_menu(self, pos):
        menu = QMenu(self)
        self._build_column_menu(menu)
        menu.exec(self.table.horizontalHeader().mapToGlobal(pos))

    def _refresh_columns_menu(self):
        self.columns_menu.clear()
        self._build_column_menu(self.columns_menu)

    def _section_moved(self, *_):
        """Fold a header drag back into the column layout.

        Qt records a drag as a visual permutation over unchanged logical
        indices. Keeping that as a second source of truth alongside the layout
        list invites the two to disagree, so the permutation is read once,
        undone, and re-expressed as the new column order.
        """
        if self._suspend_columns:
            return
        header = self.table.horizontalHeader()
        specs = self.model.columns
        order = [header.logicalIndex(visual) for visual in range(header.count())]
        if sorted(order) != list(range(len(specs))):
            return  # header and model briefly out of step; nothing safe to do
        self._suspend_columns = True
        try:
            for target in range(header.count()):
                current = header.visualIndex(target)
                if current != target:
                    header.moveSection(current, target)
        finally:
            self._suspend_columns = False
        self._set_columns([specs[i].key for i in order])

    def _section_resized(self, logical: int, _old: int, new: int):
        if self._suspend_columns or new <= 0:
            return
        specs = self.model.columns
        if 0 <= logical < len(specs):
            self._column_widths[specs[logical].key] = new
            self._save_columns()

    # --- live capture -------------------------------------------------------
    def _toggle_capture(self):
        if self.session is not None:
            self.stop_capture()
        else:
            self.start_capture()

    def start_capture(self, socket_factory=None):
        """Begin capturing. socket_factory is injected by the self-test."""
        if self.session is not None:
            return
        if self.model.total_count and socket_factory is None:
            answer = QMessageBox.question(
                self, "PcapView",
                "Starting a capture replaces the packets currently loaded. Continue?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if answer != QMessageBox.Yes:
                return

        iface = self.iface_combo.currentData() or self.iface_combo.currentText()
        session = CaptureSession(
            iface, self.capture_filter_edit.text(), socket_factory=socket_factory
        )
        try:
            session.start()
        except CaptureError as exc:
            if exc.permission_denied:
                self._show_permission_help(exc)
            else:
                QMessageBox.warning(
                    self, "Could not start capture",
                    f"Capture on {iface} failed to start.\n\n{exc}\n\n"
                    "If you set a capture filter, check it uses BPF syntax "
                    "(e.g. 'tcp port 443').",
                )
            return

        self.session = session
        self._capture_base_time = None
        self._live_number = 0
        self.model.set_records([])
        self.detail.show_packet(None)
        self.hexview.show_bytes(None)
        self._current_path = None
        self.setWindowTitle(f"PcapView — capturing on {iface}")
        self.capture_button.setText("Stop Capture")
        self.iface_combo.setEnabled(False)
        self.capture_filter_edit.setEnabled(False)
        self._update_status()
        self.capture_timer.start()

    def _ingest(self, packets):
        """Dissect drained packets and append them to the list."""
        if not packets:
            return
        if self._capture_base_time is None:
            self._capture_base_time = float(packets[0].time)
        records = []
        for pkt in packets:
            self._live_number += 1
            records.append(self._dissect_live(pkt))
        self.model.append_records(records)
        self._update_status()

    def _dissect_live(self, pkt):
        """Dissect one captured packet, keeping it even if dissection fails.

        A packet we cannot dissect still belongs in the list and in anything
        the user saves, so it gets a placeholder row rather than being dropped.
        """
        try:
            return dissect_packet(pkt, self._live_number, self._capture_base_time)
        except Exception:
            try:
                raw = bytes(pkt)
            except Exception:
                raw = b""
            try:
                relative_time = float(pkt.time) - self._capture_base_time
            except Exception:
                relative_time = 0.0
            return PacketRecord(
                number=self._live_number, time=relative_time, src="", dst="",
                protocol="?", length=len(raw), info="[dissection failed]",
                raw=raw, pkt=pkt,
            )

    def _drain_capture(self):
        session = self.session
        if session is None:
            return

        self._ingest(session.drain())

        # A capture can die after startup (interface down, socket closed by the
        # OS). Surface it instead of silently showing a frozen packet list.
        if session.died_unexpectedly():
            # The sniffer thread is gone, so nothing more can arrive and this
            # last drain is race-free — it keeps packets that landed between
            # the drain above and the thread dying.
            self._ingest(session.drain())
            error = session.error
            self.stop_capture(unexpected=True)
            detail = f"\n\n{error}" if error else ""
            QMessageBox.warning(
                self, "Capture stopped",
                "The capture ended unexpectedly. Packets captured so far are "
                f"still listed.{detail}",
            )

    def stop_capture(self, unexpected: bool = False):
        if self.session is None:
            return
        self.capture_timer.stop()
        session = self.session
        if not unexpected:
            # Take anything queued between the last tick and the stop click.
            self._ingest(session.drain())
        session.stop()
        self.session = None
        self.capture_button.setText("Start Capture")
        self.iface_combo.setEnabled(True)
        self.capture_filter_edit.setEnabled(True)
        self.setWindowTitle("PcapView — captured packets (unsaved)")
        self._update_status()

    # --- saving -------------------------------------------------------------
    def _save_dialog(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save capture as", os.path.join(os.path.expanduser("~"), "capture.pcap"),
            "Capture files (*.pcap);;All files (*)",
        )
        if path:
            self.save_capture(path)

    def save_capture(self, path: str) -> bool:
        # Snapshot before writing so a drain tick appending mid-write cannot
        # mutate the list being serialized.
        packets = self.model.snapshot_packets()
        if not packets:
            self.statusBar().showMessage("Nothing to save")
            return False
        try:
            wrpcap(path, packets)
        except Exception as exc:
            QMessageBox.critical(self, "PcapView", f"Could not save {path}:\n{exc}")
            return False
        self.statusBar().showMessage(f"Saved {len(packets)} packets to {path}")
        return True

    # --- file loading -------------------------------------------------------
    def _open_dialog(self):
        if self.session is not None:
            answer = QMessageBox.question(
                self, "PcapView",
                "A capture is running. Stop it and open a file?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if answer != QMessageBox.Yes:
                return
            self.stop_capture()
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
        # Pale wash on light, deep wash on dark — the pairing has to flip, or
        # one of the two is unreadable. The text colour comes from the theme
        # rather than being pinned to black.
        if getattr(self, "_dark", False):
            good, bad, ink = "#1f3a24", "#432026", "#e6e6e6"
        else:
            good, bad, ink = "#d8f5d0", "#f5d0d0", "#1a1a1a"
        try:
            compile_filter(text)
            self.filter_edit.setStyleSheet(f"background-color: {good}; color: {ink};")
        except FilterError:
            self.filter_edit.setStyleSheet(f"background-color: {bad}; color: {ink};")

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
        self.save_action.setEnabled(total > 0)

        if self.session is not None:
            counts = f"{total} packets"
            if shown != total:
                counts = f"{shown} of {total} packets displayed"
            self.statusBar().showMessage(
                f"Capturing on {self.session.iface} — {counts}"
            )
            return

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

    # --- follow stream ---------------------------------------------------------
    def _context_menu(self, pos):
        rec = self.model.record_at(self.table.indexAt(pos).row())
        if rec is None:
            return
        menu = QMenu(self)
        follow = menu.addAction("Follow TCP Stream")
        follow.setEnabled(TCP in rec.pkt)

        if menu.exec(self.table.viewport().mapToGlobal(pos)) is follow:
            self.open_follow_stream(rec)

    def open_follow_stream(self, rec):
        dialog = FollowStreamDialog(self.model.all_records, rec, self)
        dialog.show()
        return dialog

    def closeEvent(self, event):
        self.capture_timer.stop()
        if self.session is not None:
            self.session.stop()
            self.session = None
        super().closeEvent(event)

    # --- scripted end-to-end check (python main.py --self-test <pcap>) ------
    def run_self_test(self, path: str):
        """Drive the real widget stack end to end, then exit 0 (pass) or 1.

        Phase 1 covers file loading, filters, panes and follow-stream; phase 2
        replays the sample through the live-capture pipeline using a fake BPF
        socket, so the capture path is exercised without any privileges.
        """
        state = {}

        def fail():
            traceback.print_exc()
            QApplication.exit(1)

        def phase_file():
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

                # TLS is the most import-fragile subsystem (scapy ships the TLS
                # layer opt-in), so the bundled app must prove SNI still parses,
                # not just that the window opens. Note the filter grammar has no
                # quoted string literals — bare words only.
                self.filter_edit.setText("tls")
                self.apply_filter()
                tls_count = self.model.visible_count
                assert tls_count > 0, "no TLS packets after filter"

                self.filter_edit.setText("tls.sni == example.com")
                self.apply_filter()
                assert self.model.visible_count == 1, (
                    f"tls.sni matched {self.model.visible_count} packets, expected 1"
                )
                rec = self._selected_record()
                assert rec is not None, "TLS row not selected"
                assert rec.protocol.startswith("TLSv1"), (
                    f"TLS row protocol is {rec.protocol!r}"
                )
                assert "SNI=example.com" in rec.info, (
                    f"SNI missing from Info: {rec.info!r}"
                )
                assert self.detail.topLevelItemCount() > 1, "TLS detail tree empty"
                state["tls_info"] = rec.info

                self.clear_filter()
                self.table.selectRow(0)
                state["dns_count"] = dns_count
                state["tls_count"] = tls_count
                phase_columns()
            except Exception:
                fail()

        def phase_columns():
            """Column show/hide/reorder against the real header and model.

            The selection checks matter more than they look: set_columns resets
            the model, and a reset that drops the selection silently blanks the
            detail and hex panes.
            """
            try:
                def titles():
                    return [self.model.headerData(i, Qt.Horizontal, Qt.DisplayRole)
                            for i in range(self.model.columnCount())]

                original = titles()
                assert original == ["No.", "Time", "Source", "Destination",
                                    "Protocol", "Length", "Info"], (
                    f"unexpected default columns: {original}"
                )

                self._toggle_column("proto", False)
                assert "Protocol" not in titles(), f"column not hidden: {titles()}"
                assert self.model.columnCount() == 6, self.model.columnCount()
                assert self.detail.topLevelItemCount() > 1, (
                    "hiding a column cleared the detail pane"
                )

                self._toggle_column("sni", True)
                assert titles()[-1] == "TLS SNI", f"column not added: {titles()}"
                sni_col = self.model.columnCount() - 1
                sni_values = {
                    self.model.data(self.model.index(row, sni_col), Qt.DisplayRole)
                    for row in range(self.model.visible_count)
                }
                assert "example.com" in sni_values, "SNI column rendered no server name"

                # The layout must have reached the prefs store, not just the view.
                saved = [key for key, _ in
                         decode_columns(self.prefs.get(KEY_COLUMNS, ""))]
                assert saved and "proto" not in saved and saved[-1] == "sni", (
                    f"column layout not persisted: {saved}"
                )
                # …and must survive a round-trip through it.
                assert [s.key for s in resolve_layout(saved)] == saved, (
                    f"persisted layout does not resolve back: {saved}"
                )

                self._reset_columns()
                assert titles() == original, f"reset did not restore columns: {titles()}"
                assert self.detail.topLevelItemCount() > 1, (
                    "resetting columns cleared the detail pane"
                )

                phase_theme()
            except Exception:
                fail()

        def phase_theme():
            """Appearance switching, checked where it actually broke before:
            the packet list, which paints its own colours instead of
            inheriting the palette."""
            try:
                from .prefs import DARK, LIGHT, SYSTEM

                def row_colors():
                    index = self.model.index(0, 0)
                    return (self.model.data(index, Qt.BackgroundRole),
                            self.model.data(index, Qt.ForegroundRole))

                self.set_theme(LIGHT)
                assert not self._dark, "light theme resolved as dark"
                light_bg, light_fg = row_colors()
                assert light_bg is not None, "light theme lost the protocol tint"
                assert self.prefs.get(KEY_THEME, "") == LIGHT, "theme not persisted"

                self.set_theme(DARK)
                assert self._dark, "dark theme resolved as light"
                dark_bg, dark_fg = row_colors()
                assert dark_bg != light_bg, "row background did not change with the theme"
                assert dark_fg != light_fg, "row foreground did not change with the theme"
                assert self._theme_actions[DARK].isChecked(), "menu did not follow"
                assert not self._theme_actions[LIGHT].isChecked(), "menu not exclusive"

                # Foreground and background are set together or not at all. The
                # old code pinned black text regardless of background, which is
                # exactly what made the list unreadable on a dark palette.
                unpaired = [
                    row for row in range(self.model.visible_count)
                    if (self.model.data(self.model.index(row, 0), Qt.BackgroundRole)
                        is None)
                    != (self.model.data(self.model.index(row, 0), Qt.ForegroundRole)
                        is None)
                ]
                assert not unpaired, f"rows with unpaired fg/bg: {unpaired[:5]}"

                # Panes must survive the switch — set_dark uses dataChanged
                # rather than a model reset precisely so selection is kept.
                assert self.detail.topLevelItemCount() > 1, (
                    "switching theme cleared the detail pane"
                )
                assert self.hexview.toPlainText(), "switching theme cleared the hex view"

                # A stream dialog opened under a dark palette must not paint
                # its HTML in the light colours.
                rec = next(r for r in self.model.all_records if TCP in r.pkt)
                dialog = self.open_follow_stream(rec)
                dialog.close()

                self.set_theme(SYSTEM)
                assert self.prefs.get(KEY_THEME, "") == SYSTEM, "system theme not persisted"

                state["file_packets"] = self.model.total_count
                phase_capture_start()
            except Exception:
                fail()

        def phase_capture_start():
            try:
                from tests.fakes import FakeBpfSocket

                packets = self.model.snapshot_packets()
                state["sample"] = packets
                self.capture_filter_edit.setText("")
                self.start_capture(
                    socket_factory=lambda **kwargs: FakeBpfSocket(packets)
                )
                assert self.session is not None, "capture did not start"
                assert self.model.total_count == 0, "packet list not cleared on start"
                assert not self.iface_combo.isEnabled(), "interface still editable"
                QTimer.singleShot(800, phase_capture_check)
            except Exception:
                fail()

        def phase_capture_check():
            try:
                expected = len(state["sample"])
                captured = self.model.total_count
                assert captured == expected, (
                    f"captured {captured} packets, expected {expected}"
                )
                status = self.statusBar().currentMessage()
                assert "Capturing on" in status, f"live counter missing: {status!r}"
                assert str(captured) in status, f"live count missing: {status!r}"

                first = self.model.record_at(0)
                assert first is not None and first.protocol == "DNS", (
                    "live packets not dissected like file packets"
                )

                # Display filter must work on live packets, mid-capture.
                self.filter_edit.setText("dns")
                self.apply_filter()
                assert self.model.visible_count == state["dns_count"], (
                    f"display filter on live capture: {self.model.visible_count} "
                    f"vs {state['dns_count']}"
                )
                self.clear_filter()

                self.stop_capture()
                assert self.session is None, "capture did not stop"
                assert self.iface_combo.isEnabled(), "controls not re-enabled"
                assert self.model.total_count == expected, "packets lost on stop"

                out = os.path.join(tempfile.gettempdir(), "pcapview_selftest.pcap")
                assert self.save_capture(out), "save reported failure"
                reloaded = load_pcap(out)
                assert len(reloaded) == expected, (
                    f"saved capture round-trip: {len(reloaded)} vs {expected}"
                )
                os.unlink(out)

                print(f"SELF-TEST PASS (file: {state['file_packets']} packets, "
                      f"{state['dns_count']} DNS, {state['tls_count']} TLS "
                      f"[{state['tls_info']}]; live capture: {captured} packets "
                      f"streamed, filtered, stopped and saved)")
                QApplication.exit(0)
            except Exception:
                fail()

        QTimer.singleShot(300, phase_file)
