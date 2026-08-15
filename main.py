#!/usr/bin/env python
"""PcapView entry point.

Usage:
    python main.py [capture.pcap]
    python main.py --self-test samples/sample.pcap   # scripted GUI check, exits 0/1
"""

import argparse
import sys

from PySide6.QtWidgets import QApplication

from pcapview.main_window import MainWindow
from pcapview.prefs import MemoryPrefs


def _launch_args(argv):
    """Drop the process-serial-number argument macOS sometimes passes.

    LaunchServices can hand a bundled app a -psn_0_12345 argument. argparse
    would reject it and SystemExit(2) into a Console log the user never sees,
    so the app would just fail to open. No real invocation starts with -psn_.
    """
    return [a for a in argv if not a.startswith("-psn_")]


def main():
    parser = argparse.ArgumentParser(description="Wireshark-style pcap viewer")
    parser.add_argument("pcap", nargs="?", help="capture file to open on startup")
    parser.add_argument("--self-test", action="store_true",
                        help="open the file, exercise filters/panes/follow-stream, exit")
    args = parser.parse_args(_launch_args(sys.argv[1:]))

    if args.self_test and not args.pcap:
        parser.error("--self-test requires a capture file argument")

    app = QApplication(sys.argv)
    app.setApplicationName("PcapView")
    # QSettings derives its plist path from this, so it has to be set before
    # any Prefs is constructed. Deliberately no organization *domain*: with one
    # set, Qt writes to com.<domain-with-dashes>.PcapView.plist, a second file
    # alongside the com.pcapview.PcapView.plist that macOS already keeps this
    # app's dialog state in. Name alone puts us in that same, correct plist.
    app.setOrganizationName("PcapView")

    # The scripted check runs against a scratch store: it must not be able to
    # fail because of a layout the user saved, nor overwrite one.
    window = MainWindow(prefs=MemoryPrefs() if args.self_test else None)
    window.show()

    if args.self_test:
        window.run_self_test(args.pcap)
    elif args.pcap:
        window.open_file(args.pcap)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
