#!/usr/bin/env python
"""PcapView entry point.

Usage:
    python main.py [capture.pcap]
    python main.py --self-test samples/sample.pcap   # scripted GUI check, exits 0/1
    python main.py --recon-live-check                # one real HTTPS lookup, exits 0/1
"""

import argparse
import sys

from PySide6.QtWidgets import QApplication

from pcapview.main_window import MainWindow


def _launch_args(argv):
    """Drop the process-serial-number argument macOS sometimes passes.

    LaunchServices can hand a bundled app a -psn_0_12345 argument. argparse
    would reject it and SystemExit(2) into a Console log the user never sees,
    so the app would just fail to open. No real invocation starts with -psn_.
    """
    return [a for a in argv if not a.startswith("-psn_")]


def recon_live_check():
    """One real DNS-over-HTTPS lookup against an allow-listed target.

    This exists because the TLS trust store is the one thing that cannot be
    verified offline or from a source checkout: the frozen bundle has no
    OpenSSL installation behind it, so a build that forgets certifi fails
    *only* on the user's machine, *only* for the HTTPS providers, and looks
    like a provider outage rather than a packaging bug. Running it inside
    PcapView.app is the check.

    It takes no target argument on purpose. The target is whatever the
    allow-list already authorizes, so this adds no way to name one — the same
    reason the recon window offers a combo box and not a text field.

    Not part of the test suite, which never touches the network. Exits 0 on a
    successful lookup, 1 on any failure.
    """
    from pcapview import recon_net
    from pcapview.recon_targets import TargetNotAllowed, config_path, load_allow_list

    print(f"allow-list: {config_path()}")
    print(f"CA bundle : {recon_net.ca_bundle_path()}")

    allow = load_allow_list()
    # Prefer a name over an address: "A 192.0.2.10" is a well-formed query that
    # correctly returns no records, and this check must not report FAIL for a
    # healthy trust store just because the allow-list happens to list an IP
    # first. selectable_targets() is the fallback for a names-free list.
    value = next((entry.domain for entry in allow.entries if entry.domain), None)
    if value is None:
        selectable = allow.selectable_targets()
        if not selectable:
            print("FAIL: no selectable target in the allow-list — "
                  "nothing to look up.")
            return 1
        value = selectable[0][0]

    try:
        target = allow.authorize(value)
    except TargetNotAllowed as exc:
        print(f"FAIL: {exc}")
        return 1

    print(f"querying  : A {target.value} via DNS-over-HTTPS")
    try:
        answer = recon_net.doh_query(target, target.value, "A")
    except recon_net.ReconTransportError as exc:
        print(f"FAIL: {exc}")
        return 1

    # What is under test is the TLS handshake and certificate verification. A
    # parsed DNS response proves both, whether or not the name has an A record
    # — an allow-list of internal or .invalid names is not a build failure.
    if "Status" not in answer:
        print(f"FAIL: HTTPS succeeded but the response was not a DNS answer "
              f"({answer!r})")
        return 1

    records = answer.get("Answer") or []
    for record in records:
        print(f"  {record.get('name')} {record.get('TTL')} "
              f"type={record.get('type')} {record.get('data')}")
    if not records:
        print(f"  (no A record for {target.value}; DNS Status="
              f"{answer['Status']})")
    print(f"RECON LIVE CHECK PASS ({len(records)} record(s), "
          f"certificate verified)")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Wireshark-style pcap viewer")
    parser.add_argument("pcap", nargs="?", help="capture file to open on startup")
    parser.add_argument("--self-test", action="store_true",
                        help="open the file, exercise filters/panes/follow-stream, exit")
    parser.add_argument("--recon-live-check", action="store_true",
                        help="make one real DNS-over-HTTPS lookup against an "
                             "allow-listed target and exit (verifies this "
                             "build's CA trust store)")
    args = parser.parse_args(_launch_args(sys.argv[1:]))

    if args.self_test and not args.pcap:
        parser.error("--self-test requires a capture file argument")

    # Reject the positional rather than ignoring it. The flag takes no target
    # and never will, so `--recon-live-check example.com` must not look like it
    # was honoured — that is the affordance the "no path accepts a typed
    # target" rule exists to deny.
    if args.recon_live_check and args.pcap:
        parser.error("--recon-live-check takes no argument — it queries the "
                     "first target in the allow-list, which is the only way "
                     "to name one")

    # Before QApplication: this check needs no GUI, and starting one would
    # bounce the Dock icon for a command-line invocation.
    if args.recon_live_check:
        sys.exit(recon_live_check())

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
