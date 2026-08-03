"""Recon window: passive reconnaissance against allow-listed targets only.

Deliberately a separate top-level window, not a tab in the packet-analysis
three-pane layout (see CLAUDE.md's "Decision: a separate window, not a tab").
Recon has no packets, no selection, no hex — sharing MainWindow's chrome
would imply a relationship to packet analysis that doesn't exist, and a tool
that makes outbound network requests should look visibly different from the
passive local viewer it sits next to.

Derivation (looking up an IP found in a DNS answer, or a name found in a CT
log) is never automatic — see CLAUDE.md and the recon-conventions skill. Every
additional lookup in this window is a direct result of the user right-clicking
a specific row and choosing "Look up this IP/name…"; nothing here ever calls
ReconSession.submit() on its own.
"""

from __future__ import annotations

import os
import pprint

from PySide6.QtCore import QTimer, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .recon import (PROVIDER_LABELS, PROVIDER_NAMES, ReconEvent, ReconSession,
                    ReconSessionStopped)
from .recon_targets import (
    AllowedTarget,
    AllowList,
    ReconConfigError,
    TargetNotAllowed,
    config_path,
    load_allow_list,
)
from .resources import resource_path

RECON_DRAIN_INTERVAL_MS = 150

RECON_SETUP_DOC = ("docs", "recon-authorization.md")

EMPTY_ALLOWLIST_HELP = (
    "No authorized recon targets are configured.\n\n"
    "Recon only runs against targets listed in:\n\n{path}\n\n"
    "Example entry:\n\n"
    '[[target]]\n'
    'domain = "example.com"\n'
    "subdomains = true\n"
    'note = "prod web — authorized 2026-08-02"\n\n'
    "PcapView will not guess a target for you — add one to the file above and "
    "reopen this window. The setup guide below has the full format, including "
    "IP and CIDR entries."
)

# Which follow-up providers make sense for a lookup the user explicitly
# derived from a discovered identifier. An IP found in a DNS answer wasn't
# itself resolved by anything, so "dns" doesn't apply to it; a name found in
# a CT log hasn't been resolved yet, so "rdns"/"asn" don't apply to it.
_IP_DERIVED_PROVIDERS = ("rdns", "whois", "asn")
_HOST_DERIVED_PROVIDERS = ("dns", "whois", "ct")


def _format_data(data) -> str:
    if isinstance(data, (dict, list)):
        return pprint.pformat(data, width=100)
    return str(data)


class ReconWindow(QMainWindow):
    def __init__(self, parent=None, *, net=None):
        super().__init__(parent)
        self.setWindowTitle("PcapView — Recon")
        self.resize(900, 650)
        # A QMainWindow only hides on close() by default and would otherwise
        # linger as a live-but-invisible window (with its native resources)
        # for the rest of the app's lifetime, since MainWindow keeps a strong
        # reference to prevent premature GC while it's open.
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)

        self._net = net  # None -> ReconSession uses the real pcapview.recon_net
        # A malformed allow-list must not stop this window from opening: this
        # window is the only place that can explain what is wrong with the
        # file, so failing to construct would hide the very message the user
        # needs. Load errors become an empty allow-list plus the reason.
        self._config_error: str | None = None
        try:
            self.allowlist = load_allow_list()
        except ReconConfigError as exc:
            self.allowlist = AllowList([], config_path(), exists=False)
            self._config_error = str(exc)
        self.session: ReconSession | None = None

        # QTreeWidgetItem -> (value, kind, parent AllowedTarget) for rows a
        # user can right-click to derive a follow-up lookup from.
        self._derivable: dict[QTreeWidgetItem, tuple[str, str, AllowedTarget]] = {}
        # AllowedTarget -> the tree row representing that specific lookup, so
        # a draining ReconEvent attaches under the row it came from rather
        # than always under the top-level target.
        self._target_items: dict[AllowedTarget, QTreeWidgetItem] = {}
        # QTreeWidgetItem -> ReconEvent, for the detail pane.
        self._item_events: dict[QTreeWidgetItem, ReconEvent] = {}

        self.drain_timer = QTimer(self)
        self.drain_timer.setInterval(RECON_DRAIN_INTERVAL_MS)
        self.drain_timer.timeout.connect(self._drain_session)

        # --- target / provider bar ------------------------------------------
        self.target_combo = QComboBox()
        self.target_combo.setToolTip(
            "Only targets listed in recon_targets.toml appear here — recon "
            "cannot be pointed at a target you haven't authorized.")
        self._refresh_targets()

        self.provider_checks: dict[str, QCheckBox] = {}
        top_row = QWidget()
        top_layout = QHBoxLayout(top_row)
        top_layout.setContentsMargins(6, 6, 6, 2)
        top_layout.addWidget(QLabel("Target:"))
        top_layout.addWidget(self.target_combo, 1)
        for name in PROVIDER_NAMES:
            box = QCheckBox(PROVIDER_LABELS[name])
            box.setChecked(True)
            self.provider_checks[name] = box
            top_layout.addWidget(box)
        self.run_button = QPushButton("Run")
        self.run_button.clicked.connect(self._run_clicked)
        self.stop_button = QPushButton("Stop")
        self.stop_button.clicked.connect(self._stop_clicked)
        self.stop_button.setEnabled(False)
        top_layout.addWidget(self.run_button)
        top_layout.addWidget(self.stop_button)

        # --- results tree + detail pane --------------------------------------
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Result", "Authorized by"])
        self.tree.setColumnWidth(0, 340)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._tree_context_menu)
        self.tree.itemSelectionChanged.connect(self._selection_changed)

        self.detail = QTextBrowser()
        self.detail.setReadOnly(True)
        self.detail.setOpenExternalLinks(False)  # never navigate on a stray click

        self._splitter = QSplitter(Qt.Horizontal)
        self._splitter.addWidget(self.tree)
        self._splitter.addWidget(self.detail)
        self._splitter.setSizes([420, 480])

        self._empty_banner = self._build_empty_banner()

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(top_row)
        layout.addWidget(self._empty_banner)
        layout.addWidget(self._splitter)
        self.setCentralWidget(central)

        self._update_empty_state()
        self._update_status()

    # --- empty allow-list state ----------------------------------------------
    def _build_empty_banner(self) -> QWidget:
        banner = QWidget()
        banner_layout = QVBoxLayout(banner)
        if self._config_error:
            message = (f"The recon allow-list could not be read:\n\n"
                       f"{self._config_error}\n\n"
                       f"Recon stays disabled until the file parses. Fix the "
                       f"problem above and reopen this window.")
        else:
            message = EMPTY_ALLOWLIST_HELP.format(path=self.allowlist.path)
        text = QLabel(message)
        text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        text.setWordWrap(True)
        banner_layout.addWidget(text)
        guide_button = QPushButton("Open setup guide")
        guide_button.clicked.connect(self._open_setup_guide)
        banner_layout.addWidget(guide_button, alignment=Qt.AlignLeft)
        banner_layout.addStretch(1)
        return banner

    def _update_empty_state(self) -> None:
        empty = len(self.allowlist) == 0
        self.run_button.setEnabled(not empty)
        self.target_combo.setEnabled(not empty)
        self._empty_banner.setVisible(empty)
        self._splitter.setVisible(not empty)

    def _open_setup_guide(self) -> None:
        path = resource_path(*RECON_SETUP_DOC)
        if not os.path.exists(path):
            QMessageBox.warning(self, "Setup guide missing",
                                 f"Expected at:\n{path}")
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(path)):
            QMessageBox.information(self, "Could not open the setup guide",
                                     f"You can read the guide directly at:\n{path}")

    def _update_status(self) -> None:
        count = len(self.allowlist)
        self.statusBar().showMessage(
            f"Allow-list: {self.allowlist.path} "
            f"({count} entr{'y' if count == 1 else 'ies'})")

    def _refresh_targets(self) -> None:
        self.target_combo.clear()
        for value, description in self.allowlist.selectable_targets():
            self.target_combo.addItem(description, value)

    def select_target(self, value: str) -> None:
        """Preselect a target, e.g. from the packet list's context menu."""
        index = self.target_combo.findData(value)
        if index >= 0:
            self.target_combo.setCurrentIndex(index)

    # --- running ---------------------------------------------------------------
    def _run_clicked(self) -> None:
        value = self.target_combo.currentData()
        if not value:
            return
        providers = [name for name, box in self.provider_checks.items() if box.isChecked()]
        if not providers:
            QMessageBox.information(self, "Nothing selected",
                                     "Choose at least one provider to run.")
            return

        self.session = ReconSession(self.allowlist, net=self._net)
        try:
            target = self.session.submit(value, providers)
        except TargetNotAllowed as exc:
            QMessageBox.warning(self, "Not authorized", str(exc))
            self.session = None
            return

        self.tree.clear()
        self.detail.clear()
        self._derivable.clear()
        self._target_items.clear()
        self._item_events.clear()

        root_item = QTreeWidgetItem([target.value, target.provenance])
        self.tree.addTopLevelItem(root_item)
        self.tree.expandItem(root_item)
        self._target_items[target] = root_item

        self.run_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.drain_timer.start()

    def _stop_clicked(self) -> None:
        if self.session is not None:
            self.session.stop()
        self.drain_timer.stop()
        self.run_button.setEnabled(True)
        self.stop_button.setEnabled(False)

    def _drain_session(self) -> None:
        if self.session is None:
            return
        for event in self.session.drain():
            self._add_event(event)
        if self.session.is_idle():
            self.drain_timer.stop()
            self.run_button.setEnabled(True)
            self.stop_button.setEnabled(False)

    # --- populating results ------------------------------------------------
    def _add_event(self, event: ReconEvent) -> None:
        parent_item = self._target_items.get(event.target)
        if parent_item is None:
            return  # belongs to a session this window has since discarded

        label = PROVIDER_LABELS.get(event.provider, event.provider)
        provider_item = QTreeWidgetItem([label if event.ok else f"{label} — error", ""])
        parent_item.addChild(provider_item)
        parent_item.setExpanded(True)
        self._item_events[provider_item] = event

        if not event.ok:
            provider_item.addChild(QTreeWidgetItem([event.error or "unknown error", ""]))
            return

        data = event.data or {}
        if event.provider == "dns":
            for record_type, values in data.items():
                for value in values:
                    child = QTreeWidgetItem([f"{record_type}  {value}", ""])
                    provider_item.addChild(child)
                    if record_type in ("A", "AAAA"):
                        self._derivable[child] = (value, "ip", event.target)
        elif event.provider == "rdns":
            for name in data.get("names", []):
                provider_item.addChild(QTreeWidgetItem([name, ""]))
        elif event.provider == "ct":
            for name in sorted(data.get("names", {})):
                child = QTreeWidgetItem([name, ""])
                provider_item.addChild(child)
                self._derivable[child] = (name, "host", event.target)
        elif event.provider == "whois":
            provider_item.addChild(QTreeWidgetItem([f"source: {data.get('source')}", ""]))
        elif event.provider == "asn":
            for key, value in data.items():
                provider_item.addChild(QTreeWidgetItem([f"{key}: {value}", ""]))
        provider_item.setExpanded(True)

    # --- per-item derivation -------------------------------------------------
    def _can_derive(self, value: str, parent_target: AllowedTarget) -> tuple[bool, str]:
        try:
            self.allowlist.authorize(value, derived_from=parent_target)
            return True, ""
        except TargetNotAllowed as exc:
            return False, exc.reason

    def _tree_context_menu(self, pos) -> None:
        item = self.tree.itemAt(pos)
        if item is None or item not in self._derivable:
            return
        value, kind, parent_target = self._derivable[item]
        allowed, reason = self._can_derive(value, parent_target)

        menu = QMenu(self)
        action = menu.addAction(f"Look up this {'IP' if kind == 'ip' else 'name'}…")
        action.setEnabled(allowed)
        if not allowed:
            action.setToolTip(reason)
        chosen = menu.exec(self.tree.viewport().mapToGlobal(pos))
        if chosen is action:
            self._derive_lookup(value, kind, parent_target)

    def _derive_lookup(self, value: str, kind: str, parent_target: AllowedTarget) -> None:
        if self.session is None:
            QMessageBox.information(self, "No active session",
                                     "Run a lookup first, then derive from its results.")
            return
        providers = _IP_DERIVED_PROVIDERS if kind == "ip" else _HOST_DERIVED_PROVIDERS
        try:
            target = self.session.submit(value, providers, derived_from=parent_target)
        except TargetNotAllowed as exc:
            QMessageBox.warning(self, "Not authorized", str(exc))
            return
        except ReconSessionStopped:
            # Stop leaves self.session set (its results stay on screen), so the
            # None guard above passes and a derive from those results reaches a
            # session that will not take work. A Qt slot must not raise.
            QMessageBox.information(
                self, "Session stopped",
                "This session was stopped. Run a lookup again to derive from "
                "its results.")
            return

        parent_item = self._target_items.get(parent_target)
        row_item = QTreeWidgetItem([target.value, target.provenance])
        if parent_item is not None:
            parent_item.addChild(row_item)
            parent_item.setExpanded(True)
        else:
            self.tree.addTopLevelItem(row_item)
        self._target_items[target] = row_item
        if not self.drain_timer.isActive():
            self.drain_timer.start()
            self.stop_button.setEnabled(True)

    # --- detail pane -----------------------------------------------------------
    def _selection_changed(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            self.detail.clear()
            return
        item = items[0]
        event = self._item_events.get(item)
        if event is None:
            self.detail.setPlainText(item.text(0))
            return
        lines = [
            f"Provider: {PROVIDER_LABELS.get(event.provider, event.provider)}",
            f"Target: {event.target.value}",
            f"Authorized by: {event.target.provenance}",
            "",
        ]
        lines.append(f"Error: {event.error}" if not event.ok else _format_data(event.data))
        self.detail.setPlainText("\n".join(lines))

    # --- lifecycle -------------------------------------------------------------
    def closeEvent(self, event) -> None:
        self.drain_timer.stop()
        if self.session is not None:
            self.session.stop()
            self.session = None
        super().closeEvent(event)
