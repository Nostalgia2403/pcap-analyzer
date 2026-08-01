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


def main():
    parser = argparse.ArgumentParser(description="Wireshark-style pcap viewer")
    parser.add_argument("pcap", nargs="?", help="capture file to open on startup")
    parser.add_argument("--self-test", action="store_true",
                        help="open the file, exercise filters/panes/follow-stream, exit")
    args = parser.parse_args()

    if args.self_test and not args.pcap:
        parser.error("--self-test requires a capture file argument")

    app = QApplication(sys.argv)
    app.setApplicationName("PcapView")
    window = MainWindow()
    window.show()

    if args.self_test:
        window.run_self_test(args.pcap)
    elif args.pcap:
        window.open_file(args.pcap)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
