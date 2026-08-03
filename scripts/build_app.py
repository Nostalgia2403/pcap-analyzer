#!/usr/bin/env python
"""Build PcapView.app with PyInstaller, then verify the bundle.

    .venv/bin/python scripts/build_app.py
    .venv/bin/python scripts/build_app.py --skip-deps   # deps already installed
    .venv/bin/python scripts/build_app.py --no-verify   # build only

Verification here covers tiers 0-3 (build log, structure, bundled self-test,
clean-environment self-test). Tier 4 — double-clicking from /Applications and
actually starting a live capture — is manual; see README "Build the .app".
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "PcapView.spec"
APP = ROOT / "dist" / "PcapView.app"
WARN_LOG = ROOT / "build" / "PcapView" / "warn-PcapView.txt"


def run(cmd, **kwargs):
    print("+ " + " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, check=True, cwd=ROOT, **kwargs)


def dir_size(path: Path) -> int:
    """On-disk size, counting each real file once.

    PyInstaller cross-links every top-level file into both Contents/Frameworks
    and Contents/Resources, so following symlinks roughly doubles the figure.
    """
    return sum(
        f.stat().st_size
        for f in path.rglob("*")
        if f.is_file() and not f.is_symlink()
    )


def check_warn_log():
    """Tier 0: the build log names modules PyInstaller could not resolve."""
    if not WARN_LOG.exists():
        print("  (no warn log produced)")
        return
    interesting = [
        line.strip()
        for line in WARN_LOG.read_text().splitlines()
        if line.startswith("missing module named ")
        and any(
            f"named {pkg}" in line or f"named {pkg}." in line
            for pkg in ("scapy", "PySide6", "tests", "pcapview")
        )
    ]
    if interesting:
        # An unresolved scapy/PySide6/pcapview/tests import is a broken build,
        # not a warning — fail here rather than let a CI gate read exit 0.
        print("  unresolved app modules in the build log:")
        for line in interesting[:20]:
            print(f"    {line}")
        sys.exit("FAIL: build log reports unresolved application imports")
    print("  no unresolved scapy/PySide6/tests/pcapview imports")


def check_structure():
    """Tier 1: the things whose absence breaks launch."""
    must_exist = [
        APP / "Contents" / "MacOS" / "PcapView",
        APP / "Contents" / "Info.plist",
        APP / "Contents" / "Resources" / "samples" / "sample.pcap",
        APP / "Contents" / "Resources" / "docs" / "capture-setup.md",
        APP / "Contents" / "Resources" / "tests" / "fakes.py",
        APP / "Contents" / "Resources" / "docs" / "recon-authorization.md",
        APP / "Contents" / "Resources" / "samples" / "recon_targets.example.toml",
        # Without this every recon HTTPS provider fails certificate
        # verification in the bundle while WHOIS still works.
        APP / "Contents" / "Resources" / "certifi" / "cacert.pem",
    ]
    missing = [p for p in must_exist if not p.exists()]

    # The cocoa platform plugin is the single most common bundled-Qt failure.
    plugins = APP / "Contents" / "Frameworks" / "PySide6" / "Qt" / "plugins"
    cocoa = plugins / "platforms" / "libqcocoa.dylib"
    if not cocoa.exists():
        missing.append(cocoa)

    if missing:
        for p in missing:
            print(f"  MISSING: {p.relative_to(ROOT)}")
        sys.exit("FAIL: bundle is missing required files")
    print("  cocoa platform plugin, resources and Info.plist all present")

    # A dangling symlink makes `codesign --verify` fail for the whole bundle
    # with a misleading "No such file or directory". Pruning a Qt framework
    # without also pruning its top-level convenience symlink causes exactly
    # this, so name the broken links before codesign obscures them.
    dangling = [p for p in APP.rglob("*") if p.is_symlink() and not p.exists()]
    if dangling:
        for p in dangling:
            print(f"  DANGLING SYMLINK: {p.relative_to(APP)} -> {os.readlink(p)}")
        sys.exit("FAIL: bundle contains dangling symlinks (check the spec prune)")
    print("  no dangling symlinks")

    run(["codesign", "--verify", "--deep", "--strict", str(APP)])
    print("  ad-hoc signature verifies")


def self_test(clean_env: bool):
    """Tiers 2 and 3: drive the real widget stack inside the bundle.

    One exit code covers dissection of every sample packet (including TLS/SNI),
    the display filters, all three panes, follow-stream, and the live-capture
    pipeline through the fake BPF socket.

    clean_env reproduces what Finder gives a bundled app: no VIRTUAL_ENV, no
    PYTHONPATH, cwd of /. If the plain run passes and this one fails, the
    bundle is leaning on the host venv.
    """
    binary = APP / "Contents" / "MacOS" / "PcapView"
    sample = APP / "Contents" / "Resources" / "samples" / "sample.pcap"
    cmd = [str(binary), "--self-test", str(sample)]
    cwd = str(ROOT)

    if clean_env:
        cmd = ["/usr/bin/env", "-i", f"HOME={Path.home()}"] + cmd
        cwd = "/"

    print("+ " + " ".join(cmd), flush=True)
    rc = subprocess.run(cmd, cwd=cwd).returncode
    label = "clean-environment self-test" if clean_env else "bundled self-test"
    if rc != 0:
        sys.exit(f"FAIL: {label} exited {rc}")
    print(f"  {label}: PASS")


def main():
    parser = argparse.ArgumentParser(description="Build and verify PcapView.app")
    parser.add_argument("--skip-deps", action="store_true",
                        help="assume build dependencies are already installed")
    parser.add_argument("--no-verify", action="store_true",
                        help="build only, skip tiers 0-3")
    args = parser.parse_args()

    if not args.skip_deps:
        run([sys.executable, "-m", "pip", "install", "-q",
             "-r", str(ROOT / "requirements-dev.txt")])

    for name in ("build", "dist"):
        target = ROOT / name
        if target.exists():
            print(f"+ rm -rf {target.relative_to(ROOT)}")
            shutil.rmtree(target)

    run([sys.executable, "-m", "PyInstaller",
         "--noconfirm", "--clean", "--log-level=WARN", str(SPEC)])

    if not APP.exists():
        sys.exit(f"FAIL: {APP} was not produced")

    if not args.no_verify:
        print("\n== tier 0: build log ==")
        check_warn_log()
        print("\n== tier 1: structure and signature ==")
        check_structure()
        print("\n== tier 2: bundled self-test ==")
        self_test(clean_env=False)
        print("\n== tier 3: clean-environment self-test ==")
        self_test(clean_env=True)

    print(f"\n  app:  {APP}")
    print(f"  size: {dir_size(APP) / (1024 * 1024):.1f} MB")
    subprocess.run(["lipo", "-info", str(APP / "Contents" / "MacOS" / "PcapView")])
    print("\nNext (manual, tier 4):")
    print("  cp -R dist/PcapView.app /Applications/ && open -a PcapView")


if __name__ == "__main__":
    main()
