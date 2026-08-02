"""Live capture: interface enumeration and a background sniffing session.

Qt-free by design so headless tests can exercise the queue/error plumbing.

Threading contract (see CLAUDE.md):
  - The sniffer thread ONLY appends to a deque. It never touches Qt.
  - The GUI drains the deque on a timer, in the GUI thread.
  - Startup errors (permission, bad BPF filter) are raised synchronously by
    start() in the calling thread, because the socket is opened there.
  - Errors after startup are stored and surfaced via is_alive()/error, which
    the GUI's drain timer polls.
"""

from __future__ import annotations

import logging
import os
import threading
from collections import deque

from scapy.config import conf
from scapy.sendrecv import AsyncSniffer

BPF_DEVICE = "/dev/bpf0"

# Interfaces that are rarely what a user wants to capture on, sorted last.
_LOW_PRIORITY_PREFIXES = ("gif", "stf", "anpi", "ap", "awdl", "llw", "utun", "bridge")


class CaptureError(Exception):
    """A capture could not be started, or died while running."""

    def __init__(self, message: str, permission_denied: bool = False):
        super().__init__(message)
        self.permission_denied = permission_denied


def _looks_like_permission_error(message: str) -> bool:
    lowered = message.lower()
    return (
        "permission denied" in lowered
        or "could not open /dev/bpf" in lowered
        or "operation not permitted" in lowered
    )


def wrap_socket_error(exc: Exception) -> CaptureError:
    """Convert a scapy socket-open failure into a CaptureError."""
    message = str(exc) or exc.__class__.__name__
    return CaptureError(message, permission_denied=_looks_like_permission_error(message))


def have_capture_permission() -> bool:
    """True if the BPF devices look readable/writable by this user.

    Advisory only — used to warn before the user hits Start. The authoritative
    check is actually opening the socket.
    """
    return os.access(BPF_DEVICE, os.R_OK | os.W_OK)


def _interface_sort_key(name: str):
    if name.startswith("en"):
        rank = 0
    elif name == "lo0":
        rank = 2
    elif name.startswith(_LOW_PRIORITY_PREFIXES):
        rank = 3
    else:
        rank = 1
    return (rank, name)


def list_interfaces() -> list[tuple[str, str]]:
    """Available capture interfaces as (name, description), best guesses first.

    Description carries the IPv4 address when one is known, so the user can
    tell en0 from en4.
    """
    from scapy.arch import get_if_list

    names = sorted(set(get_if_list()), key=_interface_sort_key)
    interfaces = []
    for name in names:
        address = ""
        try:
            from scapy.arch import get_if_addr

            address = get_if_addr(name)
        except Exception:
            address = ""
        if address and address != "0.0.0.0":
            interfaces.append((name, f"{name} — {address}"))
        else:
            interfaces.append((name, name))
    return interfaces


class _ScapyLogRecorder(logging.Handler):
    """Captures scapy's warning about a socket it closed under us.

    When a capture socket fails mid-run, scapy logs the reason, drops the
    socket and lets the sniff loop end normally — so AsyncSniffer.exception
    stays None. Keeping that warning gives the user a real explanation
    instead of a bare "capture stopped".

    Two filters keep unrelated warnings out. Only records logged by the sniffer
    thread are considered: scapy's logger is global, so dissection on the GUI
    thread can emit warnings that have nothing to do with why the capture died.
    And of those, only ones that name the socket or the BPF device are kept —
    scapy dissects on the sniffer thread too, so a packet it dislikes (an
    unusable TLS cipher suite, a malformed header) would otherwise be reported
    to the user as the reason their capture stopped. Both spellings matter:
    scapy says "Socket %s failed with '%s'. It was closed." when it drops a
    socket, but the macOS capture path this app uses logs a bare
    "BPF recv_raw()" when the read from /dev/bpf fails. Dropping a message
    costs only the explanatory detail; died_unexpectedly() still detects the
    death.
    """

    _CAPTURE_HINTS = ("socket", "bpf")

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.last_message: str | None = None
        self.thread_id: int | None = None

    def emit(self, record):  # called from the sniffer thread
        if self.thread_id is None or threading.get_ident() != self.thread_id:
            return
        try:
            message = record.getMessage()
        except Exception:
            return
        lowered = message.lower()
        if any(hint in lowered for hint in self._CAPTURE_HINTS):
            self.last_message = message


class CaptureSession:
    """A running live capture feeding packets into a thread-safe queue."""

    def __init__(self, iface: str, bpf_filter: str | None = None,
                 socket_factory=None, sniffer_factory=None):
        self.iface = iface
        self.bpf_filter = (bpf_filter or "").strip() or None
        self._socket_factory = socket_factory or conf.L2listen
        self._sniffer_factory = sniffer_factory or AsyncSniffer
        self._queue: deque = deque()
        self._socket = None
        self._sniffer = None
        self._packet_count = 0
        self._started = False
        self._stopped = False
        self._callback_error: Exception | None = None
        self._log_recorder = _ScapyLogRecorder()
        self._scapy_logger = logging.getLogger("scapy.runtime")

    # --- lifecycle ----------------------------------------------------------
    def start(self):
        """Open the capture socket and start sniffing.

        Raises CaptureError (with .permission_denied set where applicable) if
        the socket cannot be opened — this happens in the calling thread, so
        the GUI can show a dialog before any thread exists.
        """
        if self._started:
            raise CaptureError("Capture already started")
        if self._stopped:
            raise CaptureError("This capture session was already stopped; "
                               "create a new CaptureSession to capture again")
        # Only warnings logged from here on describe *this* capture.
        self._log_recorder.last_message = None
        kwargs = {"iface": self.iface}
        if self.bpf_filter:
            kwargs["filter"] = self.bpf_filter
        try:
            self._socket = self._socket_factory(**kwargs)
        except Exception as exc:
            raise wrap_socket_error(exc) from exc

        self._scapy_logger.addHandler(self._log_recorder)
        try:
            self._sniffer = self._sniffer_factory(
                opened_socket=self._socket, prn=self._enqueue, store=False
            )
            self._sniffer.start()
        except Exception as exc:
            self._scapy_logger.removeHandler(self._log_recorder)
            self._close_socket()
            raise wrap_socket_error(exc) from exc
        thread = getattr(self._sniffer, "thread", None)
        self._log_recorder.thread_id = getattr(thread, "ident", None)
        self._started = True

    def _enqueue(self, packet):
        """Runs on the sniffer thread. Must not touch Qt or raise."""
        try:
            self._queue.append(packet)
        except Exception as exc:  # pragma: no cover - deque.append is total
            self._callback_error = exc

    def drain(self) -> list:
        """Pop everything queued so far. Called from the GUI thread."""
        drained = []
        queue = self._queue
        while True:
            try:
                drained.append(queue.popleft())
            except IndexError:
                break
        self._packet_count += len(drained)
        return drained

    def stop(self):
        """Stop sniffing and close the socket. Safe to call repeatedly."""
        if self._stopped:
            return
        self._stopped = True
        self._scapy_logger.removeHandler(self._log_recorder)
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass  # already dead, or never fully started
        self._close_socket()

    def _close_socket(self):
        if self._socket is not None:
            try:
                self._socket.close()
            except Exception:
                pass
            self._socket = None

    # --- health / stats -----------------------------------------------------
    def is_alive(self) -> bool:
        """True while the sniffer thread is running."""
        if not self._started or self._stopped or self._sniffer is None:
            return False
        thread = getattr(self._sniffer, "thread", None)
        if thread is None:
            return bool(getattr(self._sniffer, "running", False))
        return thread.is_alive()

    def died_unexpectedly(self) -> bool:
        """True if the sniffer thread ended without stop() being called.

        This — not `error` — is the reliable death signal: scapy handles some
        socket failures internally (logs, closes the socket, ends the loop),
        leaving no exception behind. The GUI drain timer polls this so a dead
        capture surfaces instead of silently stalling.
        """
        return self._started and not self._stopped and not self.is_alive()

    @property
    def error(self) -> CaptureError | None:
        """Why the capture died, if a reason is available.

        Checked in order: an exception from the sniff loop, an error in our
        prn callback, then the last warning scapy logged (covers sockets scapy
        closed on its own). May be None even after an unexpected death.
        """
        exc = getattr(self._sniffer, "exception", None) or self._callback_error
        if exc is not None:
            if isinstance(exc, CaptureError):
                return exc
            return wrap_socket_error(exc)
        message = self._log_recorder.last_message
        if message:
            return CaptureError(message,
                                permission_denied=_looks_like_permission_error(message))
        return None

    @property
    def packet_count(self) -> int:
        """Packets handed to the GUI so far (i.e. drained)."""
        return self._packet_count

    @property
    def pending_count(self) -> int:
        return len(self._queue)
