"""Test doubles shared by the headless smoke tests and the GUI self-test."""

from __future__ import annotations

import logging
import os

from scapy.supersocket import SuperSocket


class FakeBpfSocket(SuperSocket):
    """Stands in for a real BPF socket so capture can be tested unprivileged.

    A pipe provides readability so scapy's real select/sniff loop drives it;
    each recv() hands back the next packet. `fail_after` simulates an
    interface disappearing mid-capture.
    """

    def __init__(self, packets, fail_after=None):
        self._packets = list(packets)
        self._fail_after = fail_after
        self._served = 0
        self._read_fd, self._write_fd = os.pipe()
        os.write(self._write_fd, b"x" * len(self._packets))

    def fileno(self):
        return self._read_fd

    def recv(self, x=0):
        os.read(self._read_fd, 1)
        if self._fail_after is not None and self._served >= self._fail_after:
            raise OSError("simulated: capture device went away")
        packet = self._packets[self._served]
        self._served += 1
        return packet

    def close(self):
        for fd in (self._read_fd, self._write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class DissectionWarningSocket(FakeBpfSocket):
    """Warns from the sniffer thread the way scapy's dissection does.

    Real captures dissect on the sniffer thread, so a packet scapy dislikes
    (e.g. a TLS cipher suite it cannot instantiate) logs a warning there. It
    says nothing about the capture and must not be reported as one.
    """

    MESSAGE = "TLS cipher suite not usable. Is the cryptography Python module installed?"

    def recv(self, x=0):
        packet = super().recv(x)
        logging.getLogger("scapy.runtime").warning(self.MESSAGE)
        return packet
