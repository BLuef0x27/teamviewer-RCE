"""Unit tests for the CVE-2026-125690 version-triage logic.

Cases are drawn directly from the fixed-version matrix in the CVE-2026-125690
CNA record (TeamViewer bulletin TV-2026-1017). Run:

    python3 -I -m unittest discover -s tools/tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import check_teamviewer_version as tv  # noqa: E402


class ParseVersion(unittest.TestCase):
    def test_three_part(self):
        self.assertEqual(tv.parse_version("15.84.7"), (15, 84, 7))

    def test_two_part_pads_patch(self):
        self.assertEqual(tv.parse_version("15.84"), (15, 84, 0))

    def test_four_part(self):
        self.assertEqual(tv.parse_version("14.7.48883.0"), (14, 7, 48883, 0))

    def test_rejects_garbage(self):
        for bad in ("", "x", "15", "15.x.1", "15.84.7.1.2"):
            with self.assertRaises(ValueError):
                tv.parse_version(bad)


class DesktopCurrentChannel(unittest.TestCase):
    def test_below_fix_is_vulnerable(self):
        r = tv.evaluate("15.84.6", "full_client", "windows")
        self.assertEqual(r["status"], tv.VULNERABLE)
        self.assertEqual(r["fixed_version"], "15.84.7")

    def test_exact_fix_is_safe(self):
        r = tv.evaluate("15.84.7", "full_client", "windows")
        self.assertEqual(r["status"], tv.NOT_VULNERABLE)

    def test_newer_is_safe(self):
        for v in ("15.84.8", "15.85.0", "15.90.3", "16.0.0"):
            self.assertEqual(tv.evaluate(v, "host", "macos")["status"], tv.NOT_VULNERABLE)

    def test_old_mainline_not_on_lts_is_vulnerable(self):
        # 15.70 is not an LTS branch -> current-channel rule (15.84.7).
        r = tv.evaluate("15.70.3", "full_client", "linux")
        self.assertEqual(r["status"], tv.VULNERABLE)
        self.assertEqual(r["fixed_version"], "15.84.7")

    def test_all_desktop_products_and_platforms_have_a_rule(self):
        for product in tv.DESKTOP_PRODUCTS:
            for plat in tv.DESKTOP_PLATFORMS:
                r = tv.evaluate("15.84.6", product, plat)
                self.assertEqual(r["fixed_version"], "15.84.7", (product, plat))


class MobileCurrentChannel(unittest.TestCase):
    def test_quick_support_android(self):
        self.assertEqual(tv.evaluate("15.84.324", "quick_support", "android")["status"], tv.VULNERABLE)
        self.assertEqual(tv.evaluate("15.84.325", "quick_support", "android")["status"], tv.NOT_VULNERABLE)

    def test_quick_support_ios(self):
        self.assertEqual(tv.evaluate("15.84.418", "quick_support", "ios")["fixed_version"], "15.84.419")
        self.assertEqual(tv.evaluate("15.84.419", "quick_support", "ios")["status"], tv.NOT_VULNERABLE)

    def test_host_android(self):
        self.assertEqual(tv.evaluate("15.84.325", "host", "android")["status"], tv.VULNERABLE)

    def test_assist_ar_pilot_ios(self):
        self.assertEqual(tv.evaluate("15.84.424", "assist_ar_pilot", "ios")["fixed_version"], "15.84.425")

    def test_android_sdk(self):
        self.assertEqual(tv.evaluate("15.84.315", "android_sdk", "android")["status"], tv.VULNERABLE)
        self.assertEqual(tv.evaluate("15.84.316", "android_sdk", "android")["status"], tv.NOT_VULNERABLE)


class LtsBranches(unittest.TestCase):
    def test_15_64_windows(self):
        self.assertEqual(tv.evaluate("15.64.11", "full_client", "windows")["status"], tv.VULNERABLE)
        self.assertEqual(tv.evaluate("15.64.11", "full_client", "windows")["fixed_version"], "15.64.12")
        self.assertEqual(tv.evaluate("15.64.12", "full_client", "windows")["status"], tv.NOT_VULNERABLE)

    def test_14_7_crossplatform(self):
        for plat in ("windows", "macos", "linux"):
            r = tv.evaluate("14.7.48882", "full_client", plat)
            self.assertEqual(r["status"], tv.VULNERABLE, plat)
            self.assertEqual(r["fixed_version"], "14.7.48883", plat)
        self.assertEqual(tv.evaluate("14.7.48883", "full_client", "linux")["status"], tv.NOT_VULNERABLE)

    def test_13_2_platform_specific_fixes(self):
        self.assertEqual(tv.evaluate("13.2.36232", "host", "windows")["fixed_version"], "13.2.36233")
        self.assertEqual(tv.evaluate("13.2.154024", "host", "linux")["fixed_version"], "13.2.154025")
        self.assertEqual(tv.evaluate("13.2.154023", "host", "macos")["fixed_version"], "13.2.154024")
        # macOS 13.2.154024 is the fix -> safe.
        self.assertEqual(tv.evaluate("13.2.154024", "host", "macos")["status"], tv.NOT_VULNERABLE)

    def test_15_64_non_windows_falls_through_to_current(self):
        # 15.64 LTS is Windows-only; a Linux 15.64 is handled by the current rule.
        r = tv.evaluate("15.64.11", "full_client", "linux")
        self.assertEqual(r["fixed_version"], "15.84.7")
        self.assertEqual(r["status"], tv.VULNERABLE)


class Unknowns(unittest.TestCase):
    def test_unmatched_product_platform_is_unknown(self):
        r = tv.evaluate("15.84.6", "quick_support", "freebsd")
        self.assertEqual(r["status"], tv.UNKNOWN)
        self.assertIsNone(r["fixed_version"])


if __name__ == "__main__":
    unittest.main()
