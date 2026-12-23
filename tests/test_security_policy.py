#!/usr/bin/env python3
"""Focused local checks for the dated security policy.

Only dpkg's read-only version comparator is invoked. No apt update/install,
network request, service operation, remote host, or persistent write is used.
"""

from __future__ import annotations

import copy
import datetime
import importlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest import mock


sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
policy = importlib.import_module("security_policy")
TODAY = "2026-12-21"


def dpkg_compare(left, operation, right):
    result = subprocess.run(
        ["dpkg", "--compare-versions", left, operation, right],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError("dpkg comparison failed")
    return result.returncode == 0


def inventory_row(source, version, *, package=None, binary_version=None, status="installed"):
    return {
        "package": package or ("certbot" if source == "python-certbot" else source),
        "version": binary_version or version,
        "source_package": source,
        "source_version": version,
        "status": status,
    }


def evaluate(info, rows, compare=dpkg_compare, *, required=("nginx",), today=TODAY):
    return policy.evaluate_packages(info, rows, compare, required_sources=required, today=today)


class PolicyFreshnessAndIdentity(unittest.TestCase):
    def test_review_window_has_explicit_utc_boundary_and_rejects_clock_errors(self):
        cases = (
            ("2026-12-21", "PASS"),
            ("2026-12-20", "UNKNOWN"),
            ("2026-12-23", "PASS"),  # Previous policy expired here.
            (datetime.date(2027, 1, 19), "PASS"),
            (datetime.datetime(2027, 1, 19, 23, 59, 59, tzinfo=datetime.timezone.utc), "PASS"),
            (datetime.datetime(2027, 1, 20, tzinfo=datetime.timezone.utc), "STALE"),
            (datetime.datetime.fromisoformat("2027-01-20T01:59:59+02:00"), "PASS"),
            (datetime.datetime.fromisoformat("2027-01-19T19:00:00-05:00"), "STALE"),
            ("2027-01-21", "STALE"),
            ("2026-02-31", "UNKNOWN"),
            ("20261201", "UNKNOWN"),
            (datetime.datetime(2027, 1, 1), "UNKNOWN"),
            (False, "UNKNOWN"),
        )
        self.assertEqual(policy.SECURITY_POLICY_ID, "https-node-curated-" + TODAY)
        self.assertEqual(policy.SECURITY_POLICY_VALID_UNTIL, "2027-01-20")
        for value, expected in cases:
            with self.subTest(value=value):
                check = policy.verify_policy_freshness(value)
                self.assertEqual(check["status"], expected)
                self.assertEqual(check["blocking"], expected != "PASS")

    def test_rebuilt_runtime_requires_its_own_exact_identity(self):
        current = policy.SECURITY_APPROVED_BUNDLE
        previous = policy.SECURITY_031_BUNDLE
        self.assertEqual(policy.evaluate_pinned_release(*current, today=TODAY)["status"], "PASS")
        self.assertEqual(policy.evaluate_pinned_release(*current, today="2027-01-20")["status"], "STALE")
        self.assertEqual(policy.certbot_manifest_digest(*current), policy.certbot_manifest_digest(*previous))
        for identity in ((current[0], previous[1]), (previous[0], current[1]), (current[0], "0" * 64)):
            self.assertEqual(policy.evaluate_pinned_release(*identity, today=TODAY)["status"], "UNKNOWN")
            with self.assertRaises(ValueError):
                policy.certbot_manifest_digest(*identity)

    def test_vendor_313_archive_is_blocked_and_cannot_replace_the_rebuild(self):
        vendor = policy.SECURITY_VENDOR_313_BUNDLE
        report = policy.evaluate_pinned_release(*vendor, today="2026-12-23")
        self.assertEqual(report["status"], "BLOCKED")
        self.assertEqual(report["checks"][-1]["code"], "bundle_xray_dtls")
        for version, sha in ((vendor[0], policy.SECURITY_APPROVED_BUNDLE[1]),
                             (policy.SECURITY_APPROVED_BUNDLE[0], vendor[1])):
            result = policy.evaluate_pinned_release(version, sha, today="2026-12-23")
            self.assertEqual(result["status"], "UNKNOWN")
        with self.assertRaises(ValueError):
            policy.certbot_manifest_digest(*vendor)

    def test_previous_runtime_is_recognized_for_maintenance_but_blocked_for_install(self):
        for identity in (policy.SECURITY_031_BUNDLE, policy.SECURITY_RC4_BUNDLE, policy.SECURITY_LEGACY_BUNDLE):
            result = policy.evaluate_pinned_release(*identity, today=TODAY)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["checks"][-1]["code"], "bundle_go_stdlib")
            self.assertTrue(result["blocking"])
            self.assertTrue(policy.certbot_manifest_digest(*identity))

    def test_unreviewed_ubuntu_binary_and_source_combinations(self):
        info = {"ID": "ubuntu", "VERSION_ID": "26.04", "VERSION_CODENAME": "resolute"}
        fixed = "1.28.3-2ubuntu1.16"
        valid = inventory_row("nginx", fixed)
        doc = dict(valid, package="nginx-doc")
        self.assertEqual(evaluate(info, [doc], lambda *_: True)["status"], "UNKNOWN")
        for version in (fixed + ".1", fixed + "~bpo1", fixed + "+local", fixed + "\n",
                        "1:" + fixed, "1.30.9-1", "1.28.3-2ubuntu2.16", "1.24.0-2ubuntu7.23"):
            with self.subTest(version=version):
                self.assertEqual(evaluate(info, [inventory_row("nginx", version)], lambda *_: True)["status"], "UNKNOWN")
        for extra in (dict(valid, version=fixed + "+b1", package="nginx-common"),
                      dict(valid, source_version="1.28.3-2ubuntu1.15", package="nginx-common"),
                      dict(valid, package="libnginx-mod-stream:amd64", source_package="vendor"),
                      dict(valid, package="nginx:arm64"),
                      dict(valid, package="custom-nginx")):
            self.assertEqual(evaluate(info, [valid, extra], lambda *_: True)["status"], "UNKNOWN")
        for version in ("4.0.0-4ubuntu0.1", "4.0.0-4ubuntu0.999"):
            result = evaluate(info, [inventory_row("python-certbot", version)], lambda *_: False,
                              required=("certbot",))
            self.assertEqual(result["status"], "BLOCKED")

    def test_reviewed_archive_is_blocked_and_unknown_identity_is_never_approved(self):
        report = policy.evaluate_pinned_release(
            policy.SECURITY_BLOCKED_BUNDLE_VERSION, policy.SECURITY_BLOCKED_BUNDLE_SHA256, today=TODAY,
        )
        self.assertEqual(report["status"], "BLOCKED")
        self.assertTrue(report["blocking"])
        advisories = [check for check in report["checks"] if check["status"] == "BLOCKED"]
        self.assertEqual({check["code"] for check in advisories},
                         {"bundle_go_stdlib", "bundle_brotli", "bundle_compress"})
        self.assertTrue(all(check["refs"] for check in advisories))
        for version, digest in (
            ("v3.11.0", "0" * 64),
            ("v3.11.1", policy.SECURITY_BLOCKED_BUNDLE_SHA256),
            ("latest", policy.SECURITY_BLOCKED_BUNDLE_SHA256),
            ("v3.11.0", None),
        ):
            with self.subTest(version=version, digest=digest):
                result = policy.evaluate_pinned_release(version, digest, today=TODAY)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertTrue(result["blocking"])
        # Reports must be JSON data detached from the static review record.
        json.dumps(report)
        advisories[0]["observed"]["panel_go"] = "changed"
        fresh = policy.evaluate_pinned_release("v3.11.0", policy.SECURITY_BLOCKED_BUNDLE_SHA256, today=TODAY)
        self.assertEqual(next(check for check in fresh["checks"] if check["code"] == "bundle_go_stdlib")["observed"]["panel_go"], "1.27.3")


@unittest.skipUnless(shutil.which("dpkg"), "Requires the read-only Debian version comparator")
class PackagePolicyGuards(unittest.TestCase):
    def test_verified_ubuntu_revisions_in_both_inventory_phases(self):
        for release, base, number in (("24.04", "1.24.0-2ubuntu7.", 23), ("26.04", "1.28.3-2ubuntu1.", 16)):
            info = {"ID": "ubuntu", "VERSION_ID": release}
            for phase in ("installed", "candidate"):
                for offset, status in ((-2, "BLOCKED"), (-1, "BLOCKED"), (0, "PASS"), (1, "UNKNOWN")):
                    with self.subTest(release=release, phase=phase, offset=offset):
                        version = base + str(number + offset)
                        rows = [inventory_row("nginx", version, package=name, status=phase)
                                for name in ("nginx:amd64", "nginx-common", "libnginx-mod-stream")]
                        result = evaluate(info, rows)
                        self.assertEqual(result["status"], status)
                        self.assertEqual(result["blocking"], status != "PASS")
                        for check in result["checks"][2:]:
                            self.assertEqual(check["status"], status)
                            self.assertIn("https://ubuntu.com/security/notices/USN-9796-1", check["refs"])
            fixed = inventory_row("nginx", base + str(number))
            self.assertEqual(evaluate(info, [dict(fixed, source_version="0:" + fixed["version"])])["status"], "PASS")
            old = inventory_row("nginx", base + str(number - 1), package="libnginx-mod-stream")
            self.assertEqual(evaluate(info, [fixed, old])["status"], "BLOCKED")

    def test_debian_unfixed_and_future_revisions_do_not_inherit_ubuntu_fixes(self):
        for release, branch in (("12", "1.22.1-9+deb12u"), ("13", "1.26.3-3+deb13u")):
            info = {"ID": "debian", "VERSION_ID": release}
            for version, status in ((branch + "11", "BLOCKED"), (branch + "12", "BLOCKED"),
                                    (branch + "13", "UNKNOWN"), (branch + "16", "UNKNOWN"),
                                    (branch + "12~bpo1", "UNKNOWN"), ("1.28.3-2ubuntu1.16", "UNKNOWN")):
                with self.subTest(version=version):
                    result = evaluate(info, [inventory_row("nginx", version)])
                    self.assertEqual(result["status"], status)
                    self.assertTrue(result["blocking"])

    def test_certbot_requires_reviewed_backport_and_does_not_block_nginx_only_repair(self):
        cases = (
            ({"ID": "ubuntu", "VERSION_ID": "24.04"}, "2.9.0-1"),
            ({"ID": "ubuntu", "VERSION_ID": "26.04"}, "4.0.0-4"),
            ({"ID": "debian", "VERSION_ID": "12"}, "2.1.0-4"),
            ({"ID": "debian", "VERSION_ID": "13"}, "4.0.0-2+deb13u1"),
        )
        for info, certbot in cases:
            with self.subTest(info=info):
                rule = policy.SECURITY_PACKAGE_RULES[(info["ID"], info["VERSION_ID"])]["nginx"]
                rows = [inventory_row("nginx", rule.get("minimum", rule.get("last_affected"))), inventory_row("python-certbot", certbot)]
                result = evaluate(info, rows, required=("nginx", "certbot"))
                self.assertEqual(result["status"], "BLOCKED")
                self.assertEqual(evaluate(info, rows, required=("nginx",))["status"],
                                 "PASS" if info["ID"] == "ubuntu" else "BLOCKED")
                self.assertEqual(evaluate(info, rows, required=("python-certbot",))["status"], "BLOCKED")
                self.assertEqual(evaluate(info, [inventory_row("python-certbot", "5.10.0-1")], required=("certbot",))["status"], "UNKNOWN")
        wrong_source = inventory_row("certbot", "4.0.0-4")
        self.assertEqual(evaluate(cases[1][0], [wrong_source], required=("certbot",))["status"], "UNKNOWN")

    def test_missing_or_inconsistent_inventory_cannot_report_pass(self):
        info = {"ID": "ubuntu", "VERSION_ID": "26.04"}
        valid = inventory_row("nginx", "1.28.3-2ubuntu1.16")
        missing_source = copy.deepcopy(valid)
        missing_source.pop("source_version")
        unconfigured = dict(valid, status="unpacked")
        wrong_source = dict(valid, source_package="custom-nginx")
        mixed = [valid, inventory_row("nginx", "1.28.3-2ubuntu1.16", package="nginx-common", status="candidate")]
        cases = (None, [], [None], [missing_source], [unconfigured], [wrong_source], [valid, valid], mixed)
        for rows in cases:
            with self.subTest(rows=rows):
                report = evaluate(info, rows)
                self.assertEqual(report["status"], "UNKNOWN")
                self.assertTrue(report["blocking"])
        # At the default install gate, omitting Certbot remains a failure.
        self.assertEqual(policy.evaluate_packages(info, [valid], dpkg_compare, today=TODAY)["status"], "UNKNOWN")
        # Multiple binary packages from a source must all meet the floor.
        old_common = inventory_row("nginx", "1.28.3-2ubuntu1.15", package="nginx-common")
        self.assertEqual(evaluate(info, [valid, old_common])["status"], "BLOCKED")
        self.assertEqual(evaluate(info, [dict(valid, status="candidate")])["status"], "PASS")

    def test_unsupported_os_or_requirement_is_unknown_and_expiry_blocks_valid_inventory(self):
        row = inventory_row("nginx", "1.28.3-2ubuntu1.16")
        for info in (
            None,
            {"ID": "debian"},
            {"ID": "debian", "VERSION_ID": "14"},
            {"ID": "linuxmint", "VERSION_ID": "12"},
            {"ID": "debian", "VERSION_ID": "12", "VERSION_CODENAME": "trixie"},
        ):
            with self.subTest(info=info):
                self.assertEqual(evaluate(info, [row])["status"], "UNKNOWN")
        info = {"ID": "ubuntu", "VERSION_ID": "26.04"}
        for required in ((), ("openssl",), ("certbot", "python-certbot"), "nginx"):
            with self.subTest(required=required):
                self.assertEqual(evaluate(info, [row], required=required)["status"], "UNKNOWN")
        stale = evaluate(info, [row], today="2027-01-20")
        self.assertEqual(stale["status"], "STALE")
        self.assertTrue(stale["blocking"])
        json.dumps(stale)

    def test_comparator_errors_are_unknown_and_never_treated_as_success_or_false(self):
        info = {"ID": "ubuntu", "VERSION_ID": "26.04"}
        row = inventory_row("nginx", "1.28.3-2ubuntu1.16")
        for comparator in (
            mock.Mock(side_effect=RuntimeError("private diagnostic must not be echoed")),
            mock.Mock(return_value=0),
            mock.Mock(return_value=1),
            mock.Mock(return_value=None),
        ):
            with self.subTest(comparator=comparator):
                result = evaluate(info, [row], comparator)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertNotIn("private diagnostic", json.dumps(result))
                comparator.assert_called_once_with("1.28.3-2ubuntu1.16", "ge", "1.28.3-2ubuntu1.16")


if __name__ == "__main__":
    unittest.main(verbosity=2)
