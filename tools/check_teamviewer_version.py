#!/usr/bin/env python3
"""Flag a TeamViewer build against the CVE-2026-125690 fixed-version matrix.

CVE-2026-125690 is a CVSS 10.0 unauthenticated RCE *chain* in the TeamViewer
Remote / Tensor / ONE clients. TeamViewer withheld the technical details, so
there are **no public request markers, no protocol signature and no IOCs** to
match on. The one fully grounded detection is therefore exposure triage:
compare the installed build to the fixed versions TeamViewer published in
bulletin TV-2026-1017 (mirrored in the CVE record's CNA data).

This tool is read-only. It either auto-detects the locally installed build or
evaluates a version you supply, and prints a verdict. The authoritative source
is always the bulletin:
https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/

Fixed versions (from the CVE-2026-125690 CNA record, verified 2026-12-11):
  Desktop (Full Client / Host / QuickSupport / Portable, all desktop OSes)  >= 15.84.7
  QuickSupport (Android)                                                    >= 15.84.325
  QuickSupport (iOS)                                                        >= 15.84.419
  Host (Android)                                                            >= 15.84.326
  Assist AR / Pilot (Android)                                               >= 15.84.322
  Assist AR / Pilot (iOS)                                                   >= 15.84.425
  Assist AR Smartglasses (Android)                                          >= 15.84.317
  Android TeamViewerSDK                                                     >= 15.84.316
  LTS 15.64 branch (Windows 7 & 8)                                          >= 15.64.12
  LTS 14.7 branch (Windows / macOS / Linux)                                 >= 14.7.48883
  LTS 13.2 branch (Windows)                                                 >= 13.2.36233
  LTS 13.2 branch (Linux)                                                   >= 13.2.154025
  LTS 13.2 branch (macOS)                                                   >= 13.2.154024

Usage:
  python3 -I check_teamviewer_version.py                 # auto-detect this host
  python3 -I check_teamviewer_version.py --version 15.84.6
  python3 -I check_teamviewer_version.py --version 13.2.100000 --platform linux
  python3 -I check_teamviewer_version.py --version 15.84.320 --product quick_support --platform android
  python3 -I check_teamviewer_version.py --version 15.84.6 --json

Exit codes: 0 not vulnerable, 1 vulnerable, 2 unknown/undetermined, 3 usage error.
"""
from __future__ import annotations

import argparse
import json
import platform as _platform
import sys

BULLETIN = "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/"

DESKTOP_PRODUCTS = ("full_client", "host", "quick_support", "portable")
DESKTOP_PLATFORMS = ("windows", "linux", "macos", "arm")

# LTS branches keyed by (major, minor); value maps platform -> first fixed build.
LTS_FIXES = {
    (15, 64): {"windows": (15, 64, 12)},                       # Windows 7 & 8 branch
    (14, 7): {"windows": (14, 7, 48883), "macos": (14, 7, 48883), "linux": (14, 7, 48883)},
    (13, 2): {"windows": (13, 2, 36233), "linux": (13, 2, 154025), "macos": (13, 2, 154024)},
}

# Current-channel fixes keyed by (product, platform); value is first fixed build.
CURRENT_FIXES = {
    ("quick_support", "android"): (15, 84, 325),
    ("quick_support", "ios"): (15, 84, 419),
    ("host", "android"): (15, 84, 326),
    ("assist_ar_pilot", "android"): (15, 84, 322),
    ("assist_ar_pilot", "ios"): (15, 84, 425),
    ("assist_ar_smartglasses", "android"): (15, 84, 317),
    ("android_sdk", "android"): (15, 84, 316),
}
# Every desktop product on every desktop OS is fixed at 15.84.7 on the current channel.
for _p in DESKTOP_PRODUCTS:
    for _pl in DESKTOP_PLATFORMS:
        CURRENT_FIXES[(_p, _pl)] = (15, 84, 7)

VULNERABLE, NOT_VULNERABLE, UNKNOWN = "VULNERABLE", "NOT_VULNERABLE", "UNKNOWN"


def parse_version(text):
    """'15.84.6' -> (15, 84, 6). Accepts 2-4 dotted integer components."""
    parts = str(text).strip().split(".")
    if not 2 <= len(parts) <= 4:
        raise ValueError(f"not a TeamViewer version: {text!r}")
    try:
        nums = tuple(int(p) for p in parts)
    except ValueError:
        raise ValueError(f"non-numeric version component in {text!r}") from None
    if len(nums) == 2:
        nums = nums + (0,)
    return nums


def _fmt(v):
    return ".".join(str(n) for n in v)


def evaluate(version, product="full_client", plat="windows"):
    """Return a dict verdict for a parsed/str version under (product, platform)."""
    if isinstance(version, str):
        version = parse_version(version)
    product = product.lower()
    plat = plat.lower()
    branch = version[:2]

    fixed = None
    channel = None
    if branch in LTS_FIXES and plat in LTS_FIXES[branch]:
        fixed = LTS_FIXES[branch][plat]
        channel = f"LTS {branch[0]}.{branch[1]} ({plat})"
    else:
        fixed = CURRENT_FIXES.get((product, plat))
        channel = "current channel"

    if fixed is None:
        return {
            "status": UNKNOWN,
            "version": _fmt(version),
            "product": product,
            "platform": plat,
            "fixed_version": None,
            "channel": channel,
            "note": "product/platform not in the published matrix; verify manually against TV-2026-1017",
            "source": BULLETIN,
        }

    status = VULNERABLE if version < fixed else NOT_VULNERABLE
    return {
        "status": status,
        "version": _fmt(version),
        "product": product,
        "platform": plat,
        "fixed_version": _fmt(fixed),
        "channel": channel,
        "note": (
            f"affected by CVE-2026-125690; update to {_fmt(fixed)} or later"
            if status == VULNERABLE
            else f"at or above the fixed build ({_fmt(fixed)}) for this branch"
        ),
        "source": BULLETIN,
    }


# ---------------------------------------------------------------------------
# Best-effort local detection (convenience; pass --version to skip it).
# ---------------------------------------------------------------------------
def detect_platform():
    sysname = _platform.system().lower()
    if sysname.startswith("win"):
        return "windows"
    if sysname == "darwin":
        return "macos"
    if sysname == "linux":
        return "linux"
    return sysname or "unknown"


def detect_local_version(plat):
    """Return a version string if we can read it locally, else None. Read-only."""
    try:
        if plat == "windows":
            import winreg  # noqa: PLC0415 - Windows only

            for root, key in (
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TeamViewer"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\TeamViewer"),
            ):
                try:
                    with winreg.OpenKey(root, key) as hk:
                        val, _ = winreg.QueryValueEx(hk, "Version")
                        if val:
                            return str(val)
                except OSError:
                    continue
        elif plat == "macos":
            import plistlib  # noqa: PLC0415

            plist = "/Applications/TeamViewer.app/Contents/Info.plist"
            with open(plist, "rb") as fh:
                data = plistlib.load(fh)
            return data.get("CFBundleShortVersionString")
        elif plat == "linux":
            import os  # noqa: PLC0415

            for path in ("/opt/teamviewer/version", "/opt/teamviewer/tv_bin/script/version"):
                if os.path.isfile(path):
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        line = fh.readline().strip()
                    if line:
                        return line
    except (OSError, ValueError):
        return None
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Check a TeamViewer build against the CVE-2026-125690 fixed-version matrix."
    )
    ap.add_argument("--version", help="version to evaluate, e.g. 15.84.6 (skip auto-detect)")
    ap.add_argument("--product", default="full_client",
                    help="full_client|host|quick_support|portable|assist_ar_pilot|"
                         "assist_ar_smartglasses|android_sdk (default: full_client)")
    ap.add_argument("--platform", dest="plat", default=None,
                    help="windows|linux|macos|arm|android|ios (default: this host's OS)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args(argv)

    plat = (args.plat or detect_platform()).lower()
    version = args.version
    detected = False
    if not version:
        version = detect_local_version(plat)
        detected = True
    if not version:
        msg = ("Could not read a local TeamViewer version; pass --version. "
               f"Verify against {BULLETIN}")
        if args.json:
            print(json.dumps({"status": UNKNOWN, "note": msg, "source": BULLETIN}))
        else:
            print(f"UNKNOWN: {msg}")
        return 2

    try:
        result = evaluate(version, product=args.product, plat=plat)
    except ValueError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return 3

    if detected:
        result["detected_locally"] = True

    if args.json:
        print(json.dumps(result))
    else:
        print(f"{result['status']}: TeamViewer {result['version']} "
              f"({result['product']}/{result['platform']}, {result['channel']})")
        print(f"  {result['note']}")
        print(f"  source: {result['source']}")

    return {VULNERABLE: 1, NOT_VULNERABLE: 0, UNKNOWN: 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
