# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for PcapView.app.

    .venv/bin/python scripts/build_app.py        # preferred
    .venv/bin/python -m PyInstaller --noconfirm --clean PcapView.spec

onedir bundle, arm64-thin, ad-hoc signed. See README "Build the .app".
"""

import os
import pathlib
import re

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

PROJECT = os.path.abspath(SPECPATH)  # noqa: F821 - PyInstaller injects SPECPATH

# Read the version without importing pcapview, which would drag PySide6 into
# the analysis process.
VERSION = re.search(
    r'^__version__ = "([^"]+)"',
    pathlib.Path(PROJECT, "pcapview", "__init__.py").read_text(),
    re.M,
).group(1)

BUNDLE_ID = "com.pcapview.PcapView"


# ------------------------------------------------------------------ scapy ---
# Two things here are invisible to static analysis:
#   1. scapy/layers/all.py importlib.import_module()s the ~52 names in
#      conf.load_layers, and dissector.py imports scapy.all for rdpcap.
#   2. scapy/data.py imports scapy.libs.{manuf,ethertypes,bluetoothids} from
#      inside function bodies, as fallbacks when /etc/{protocols,services,
#      ethertypes} are missing. macOS has no /etc/ethertypes, so the
#      ethertypes fallback is actually taken on every run.
# Collect the package wholesale; it is ~21 MB of source and a few MB in the PYZ.
#
# Skipped: platform trees that cannot even be imported here (collect_submodules
# walks with pkgutil, which *imports* subpackages — scapy.arch.linux raises on
# socket.AF_NETLINK on macOS) and optional-dependency shims we have no
# dependency for.
_SCAPY_SKIP = (
    "scapy.arch.linux",
    "scapy.arch.windows",
    "scapy.libs.matplot",   # needs matplotlib
    "scapy.libs.winpcapy",  # Windows-only
    "scapy.tools",
)

hiddenimports = collect_submodules(
    "scapy", filter=lambda name: not name.startswith(_SCAPY_SKIP)
)

# Belt and braces: the lazily-imported data tables and the macOS capture path.
# Already covered by the collect above — listed so that narrowing the filter
# later cannot silently drop them.
hiddenimports += [
    "scapy.libs.manuf",
    "scapy.libs.ethertypes",
    "scapy.libs.bluetoothids",
    "scapy.arch.bpf.supersocket",
    "scapy.arch.bpf.pfroute",
    # main_window.run_self_test imports this lazily; see datas below.
    "tests.fakes",
]


# ------------------------------------------------------------------- data ---
# Lands under Contents/Resources (PyInstaller cross-links Resources and
# Frameworks so sys._MEIPASS resolves either way). pcapview/resources.py
# resolves these paths for both frozen and source runs.
datas = [
    (os.path.join(PROJECT, "tests", "fakes.py"), "tests"),
    (os.path.join(PROJECT, "samples", "sample.pcap"), "samples"),
    (os.path.join(PROJECT, "docs", "capture-setup.md"), "docs"),
    # Opened from the recon window when no allow-list exists yet, plus the
    # template it points the user at. Never ship a real allow-list — the
    # example uses RFC 5737/2606 documentation space only.
    (os.path.join(PROJECT, "docs", "recon-authorization.md"), "docs"),
    (os.path.join(PROJECT, "samples", "recon_targets.example.toml"), "samples"),
]

# certifi's cacert.pem. Frozen, there is no OpenSSL installation to fall back
# on, so without this every recon HTTPS provider fails verification on the
# user's machine while port-43 WHOIS keeps working — a confusing split that
# looks like a provider outage. collect_data_files puts it at certifi/
# cacert.pem, which is where certifi.where() looks relative to its __file__.
datas += collect_data_files("certifi")


# --------------------------------------------------------------- excludes ---
# The app imports only QtCore/QtGui/QtWidgets, so most of these never enter the
# graph anyway. Listing them explicitly means a future accidental
# `import PySide6.QtCharts` fails the BUILD instead of silently adding weight.
_PYSIDE_ADDONS = [
    "Qt3DAnimation", "Qt3DCore", "Qt3DExtras", "Qt3DInput", "Qt3DLogic",
    "Qt3DRender", "QtBluetooth", "QtCharts", "QtDataVisualization",
    "QtGraphs", "QtGraphsWidgets", "QtHttpServer", "QtLocation",
    "QtMultimedia", "QtMultimediaWidgets", "QtNetworkAuth", "QtNfc",
    "QtPdf", "QtPdfWidgets", "QtPositioning", "QtQuick3D",
    "QtRemoteObjects", "QtScxml", "QtSensors", "QtSerialBus",
    "QtSerialPort", "QtSpatialAudio", "QtStateMachine", "QtTextToSpeech",
    "QtWebChannel", "QtWebEngineCore", "QtWebEngineQuick",
    "QtWebEngineWidgets", "QtWebSockets", "QtWebView", "QtAsyncio",
]
_PYSIDE_UNUSED_ESSENTIALS = [
    "QtConcurrent", "QtDBus", "QtDesigner", "QtHelp", "QtNetwork",
    "QtOpenGL", "QtOpenGLWidgets", "QtPrintSupport", "QtQml", "QtQuick",
    "QtQuickControls2", "QtQuickTest", "QtQuickWidgets", "QtSql", "QtSvg",
    "QtSvgWidgets", "QtTest", "QtUiTools", "QtXml",
]

excludes = [f"PySide6.{m}" for m in _PYSIDE_ADDONS + _PYSIDE_UNUSED_ESSENTIALS] + [
    "PySide6.scripts",
    "tkinter", "test", "unittest", "pydoc_data", "lib2to3",
    "distutils", "setuptools", "pip",
    "numpy", "matplotlib", "IPython",
    # scapy's TLS layer works without it (we never decrypt); keep it out so a
    # hook cannot quietly pull in a large crypto stack.
    "cryptography",
    "PyQt5", "PyQt6", "PySide2",
]


a = Analysis(  # noqa: F821
    [os.path.join(PROJECT, "main.py")],
    pathex=[PROJECT],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)


# -------------------------------------------------------- Qt plugin prune ---
# This is the part `excludes` cannot do. PyInstaller's PySide6.QtGui hook globs
# WHOLE plugin directories (imageformats, iconengines, platforms, ...), then
# macholib pulls each plugin's framework dependencies. So QtPdf.framework and
# QtSvg.framework arrive as dependencies of plugins, entirely independently of
# the Python-level exclude list:
#   imageformats/libqpdf.dylib    -> QtPdf.framework
#   imageformats/libqsvg.dylib    -> QtSvg.framework
#   iconengines/libqsvgicon.dylib -> QtSvg.framework
# A QTableView/QTreeWidget/QPlainTextEdit UI needs neither.
#
# Pruning HERE, before COLLECT, keeps the ad-hoc signature applied at assembly
# time valid. Deleting files from the built .app instead invalidates the bundle
# seal and gets the app SIGKILLed on arm64.
#
# libqcocoa (the platform plugin) and libqmacstyle (native look) must survive.
_PRUNE = (
    "PySide6/Qt/plugins/imageformats/libqpdf",
    "PySide6/Qt/plugins/imageformats/libqsvg",
    "PySide6/Qt/plugins/iconengines/libqsvgicon",
    "PySide6/Qt/lib/QtPdf.framework",
    "PySide6/Qt/lib/QtSvg.framework",
)

# PyInstaller also collects a top-level convenience symlink per framework
# (dest "QtSvg" -> PySide6/Qt/lib/QtSvg.framework/Versions/A/QtSvg), which the
# macOS BUNDLE step cross-links into both Contents/Frameworks and
# Contents/Resources. Dropping the framework without these leaves four dangling
# symlinks, and a dangling symlink makes `codesign --verify` fail with a
# thoroughly misleading "No such file or directory" for the whole .app.
# Exact matches, so QtSvgWidgets-style names are unaffected.
_PRUNE_EXACT = {"QtPdf", "QtSvg"}


def _keep(entry):
    dest = entry[0].replace(os.sep, "/")
    return dest not in _PRUNE_EXACT and not dest.startswith(_PRUNE)


_before = len(a.binaries) + len(a.datas)
a.binaries = [e for e in a.binaries if _keep(e)]
a.datas = [e for e in a.datas if _keep(e)]
# If this prints 0 the prefixes above no longer match what PyInstaller emits;
# check `ls -R dist/PcapView.app/Contents/Frameworks/PySide6/Qt` and fix them.
print(f"[spec] pruned {_before - len(a.binaries) - len(a.datas)} Qt entries")


pyz = PYZ(a.pure)  # noqa: F821

exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,       # onedir: .app is a directory format
    name="PcapView",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,                 # stripping Qt frameworks breaks signing
    upx=False,                   # UPX corrupts arm64 Mach-O signatures
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,        # see the CFBundleDocumentTypes note below
    target_arch="arm64",
    codesign_identity=None,      # -> ad-hoc `codesign -s -`, required on arm64
    entitlements_file=None,
)

coll = COLLECT(  # noqa: F821
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="PcapView",
)

app = BUNDLE(  # noqa: F821
    coll,
    name="PcapView.app",
    icon=os.path.join(PROJECT, "assets", "PcapView.icns"),
    bundle_identifier=BUNDLE_ID,
    version=VERSION,
    info_plist={
        "CFBundleName": "PcapView",
        "CFBundleDisplayName": "PcapView",
        "CFBundleExecutable": "PcapView",
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": VERSION,
        "CFBundlePackageType": "APPL",
        "NSPrincipalClass": "NSApplication",
        "NSHighResolutionCapable": True,
        # Matches QtCore.framework's LC_BUILD_VERSION minos.
        "LSMinimumSystemVersion": "13.0",
        "LSApplicationCategoryType": "public.app-category.developer-tools",
        "NSHumanReadableCopyright": "PcapView",
        # CFBundleDocumentTypes is deliberately absent. Declaring .pcap without
        # a QFileOpenEvent handler would make double-clicking a capture open an
        # EMPTY window, and could steal the default .pcap handler from
        # Wireshark. Add the handler first, cover it in run_self_test, then
        # declare the type.
    },
)
