#!/usr/bin/env python3
"""Ingress/egress selection regressions; no host mutation or public traffic."""

from __future__ import annotations

import argparse
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


sys.dont_write_bytecode = True
PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))
import installer_core as core
from test_panel_access import PanelTransactionFixture


# These addresses are only synthetic local-interface data. Nothing connects to them.
INGRESS = "93.184.216.34"
EGRESS = "93.184.216.35"
DOMAIN = "node.example.test"
GOOD_ROUTE = [{"dst": "1.1.1.1", "from": EGRESS, "dev": "eth0", "flags": []}]


@contextlib.contextmanager
def fresh_host(*, addresses=(INGRESS, EGRESS), interfaces=None, route=GOOD_ROUTE, route_code=0):
    calls = []

    def command(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv in (["getent", "passwd", core.USER], ["getent", "group", core.USER]):
            return subprocess.CompletedProcess(argv, 2, "", "")
        if argv == ["ip", "-j", "-4", "addr", "show", "scope", "global"]:
            rows = interfaces if interfaces is not None else [
                {"ifname": "eth0", "addr_info": [{"family": "inet", "local": value} for value in addresses]}]
            return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")
        if argv[:6] == ["ip", "-j", "-4", "route", "get", "1.1.1.1"]:
            output = route if isinstance(route, str) else json.dumps(route)
            return subprocess.CompletedProcess(argv, route_code, output, "fixture route error")
        raise AssertionError("Unexpected system command: " + repr(argv))

    with contextlib.ExitStack() as stack:
        for target, attribute, value in (
            (core.os, "geteuid", 0), (core.platform, "machine", "x86_64"),
            (core, "os_info", {"ID": "ubuntu", "VERSION_ID": "26.04"}),
            (core.Path, "is_dir", True), (core.Path, "exists", False),
            (core.Path, "is_symlink", False),
        ):
            stack.enter_context(mock.patch.object(target, attribute, return_value=value))
        stack.enter_context(mock.patch.object(core.shutil, "which", side_effect=lambda name: None if name == "nginx" else name))
        stack.enter_context(mock.patch.object(core, "command", side_effect=command))
        stack.enter_context(mock.patch.object(core, "verify_apt_trust"))
        stack.enter_context(mock.patch.object(core, "require_free_port"))
        stack.enter_context(mock.patch.object(core, "verify_public_dns", side_effect=lambda domain, address: address or INGRESS))
        stack.enter_context(mock.patch.object(core.subprocess, "run", side_effect=AssertionError("Real subprocess prohibited")))
        stack.enter_context(mock.patch.object(core.urllib.request, "urlopen", side_effect=AssertionError("Public traffic prohibited")))
        yield calls


class EgressPreflight(unittest.TestCase):
    def test_selects_two_independent_addresses_and_only_reads_a_bounded_route(self):
        with fresh_host() as calls:
            facts = core.preflight(DOMAIN, INGRESS, egress_ip=EGRESS)
        self.assertEqual((facts["bind_ip"], facts["egress_ip"]), (INGRESS, EGRESS))
        route_calls = [(argv, options) for argv, options in calls if "route" in argv]
        self.assertEqual(route_calls, [(["ip", "-j", "-4", "route", "get", "1.1.1.1", "from", EGRESS],
                                        {"check": False, "timeout": 10})])

    def test_same_address_is_allowed_and_omitting_egress_keeps_system_routing(self):
        with fresh_host(route=[{**GOOD_ROUTE[0], "from": INGRESS}]):
            facts = core.preflight(DOMAIN, INGRESS, egress_ip=INGRESS)
        self.assertEqual(facts["egress_ip"], INGRESS)
        with fresh_host() as calls:
            facts = core.preflight(DOMAIN)
        self.assertIsNone(facts["egress_ip"])
        self.assertFalse(any("route" in argv for argv, _ in calls))

    def test_invalid_nonpublic_and_nonlocal_selections_stop_before_route_lookup(self):
        for value in ("", True, "127.0.0.1", "172.17.0.1", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                      "2001:4860:4860::8888", "8.8.8.8", EGRESS + "; id", EGRESS + "\n"):
            with self.subTest(value=value), fresh_host() as calls, self.assertRaises(core.NodeError):
                core.preflight(DOMAIN, INGRESS, egress_ip=value)
            self.assertFalse(any("route" in argv for argv, _ in calls))

    def test_down_interface_fails_before_route_or_mutation_but_up_unknown_is_allowed(self):
        interfaces = [
            {"ifname": "eth0", "flags": ["UP"], "addr_info": [{"family": "inet", "local": INGRESS}]},
            {"ifname": "eth1", "flags": ["BROADCAST"], "operstate": "DOWN",
             "addr_info": [{"family": "inet", "local": EGRESS}]},
            {"ifname": "docker0", "flags": ["UP"], "addr_info": [{"family": "inet", "local": "172.17.0.1"}]},
        ]
        args = argparse.Namespace(domain=DOMAIN, bind_ip=INGRESS, egress_ip=EGRESS,
                                  reuse_stock_nginx=False, release_archive="unused.tar.gz",
                                  agree_tos=True, email="owner@example.test", acme_no_email=False)
        with fresh_host(interfaces=interfaces) as calls, \
                mock.patch.object(core, "require_release_policy"), \
                mock.patch.object(core, "new_state", side_effect=AssertionError("State creation")) as new_state, \
                mock.patch.object(core, "save_state", side_effect=AssertionError("State write")) as save_state, \
                mock.patch.object(core, "apply_apt_backports", side_effect=AssertionError("APT write")) as apt_write:
            with self.assertRaisesRegex(core.NodeError, "not assigned"):
                core.install(args)
            self.assertFalse(any("route" in argv for argv, _ in calls))
            new_state.assert_not_called()
            save_state.assert_not_called()
            apt_write.assert_not_called()
        interfaces[1].update(flags=["UP"], operstate="UNKNOWN")
        with fresh_host(interfaces=interfaces):
            facts = core.preflight(DOMAIN, INGRESS, egress_ip=EGRESS)
        self.assertEqual((facts["bind_ip"], facts["egress_ip"]), (INGRESS, EGRESS))

    def test_missing_blocked_down_and_malformed_routes_are_rejected(self):
        bad_routes = ([], {}, [None], [GOOD_ROUTE[0], GOOD_ROUTE[0]], "not json",
                      [{**GOOD_ROUTE[0], "type": "unreachable"}],
                      [{**GOOD_ROUTE[0], "type": "blackhole"}],
                      [{**GOOD_ROUTE[0], "dev": "lo"}], [{**GOOD_ROUTE[0], "dev": None}],
                      [{**GOOD_ROUTE[0], "flags": ["linkdown"]}],
                      [{**GOOD_ROUTE[0], "flags": "linkdown"}],
                      [{**GOOD_ROUTE[0], "from": INGRESS}],
                      [{**GOOD_ROUTE[0], "dst": "8.8.8.8"}])
        for route in bad_routes:
            with self.subTest(route=route), fresh_host(route=route), self.assertRaisesRegex(core.NodeError, "No usable IPv4 route"):
                core.preflight(DOMAIN, INGRESS, egress_ip=EGRESS)
        with fresh_host(route_code=2), self.assertRaises(core.NodeError):
            core.preflight(DOMAIN, INGRESS, egress_ip=EGRESS)

    def test_failed_install_preflight_cannot_write_state_or_start_package_work(self):
        args = argparse.Namespace(domain=DOMAIN, bind_ip=INGRESS, egress_ip=EGRESS,
                                  reuse_stock_nginx=False, release_archive="unused.tar.gz",
                                  agree_tos=True, email="owner@example.test", acme_no_email=False)
        with fresh_host(route=[]), contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(core, "require_release_policy"))
            forbidden = []
            for name in ("save_state", "new_state", "write_file", "extract_release", "refresh_apt", "apply_apt_backports"):
                forbidden.append(stack.enter_context(mock.patch.object(core, name, side_effect=AssertionError(name))))
            forbidden.append(stack.enter_context(mock.patch.object(core.tempfile, "TemporaryDirectory", side_effect=AssertionError("Release staging"))))
            with self.assertRaisesRegex(core.NodeError, "No usable IPv4 route"):
                core.install(args)
            for operation in forbidden:
                operation.assert_not_called()

    def test_second_local_ip_does_not_relax_domain_dns_requirements(self):
        with mock.patch.object(core.shutil, "which", return_value="dig"), \
                mock.patch.object(core, "dig_records", side_effect=[{INGRESS, EGRESS}, set()]), \
                self.assertRaisesRegex(core.NodeError, "A records disagree"):
            core.verify_public_dns(DOMAIN, INGRESS)


class EgressStateAndConfiguration(unittest.TestCase):
    def test_new_state_persists_choice_and_legacy_state_is_not_migrated(self):
        args = argparse.Namespace(transport="xhttp", email=None, site_dir="/unused-fixture",
                                  site_title="Fixture", site_description="Fixture")
        facts = {"domain": DOMAIN, "bind_ip": INGRESS, "egress_ip": EGRESS, "os": "ubuntu 26.04"}
        with mock.patch.object(core, "free_port", side_effect=[18001, 18002, 18003]):
            state = core.new_state(facts, args)
        self.assertEqual((state["bind_ip"], state["egress_ip"]), (INGRESS, EGRESS))
        legacy = {"format": "https-node-v1", "domain": DOMAIN}
        original = copy.deepcopy(legacy)
        self.assertIsNone(core.egress_settings(legacy))
        self.assertEqual(legacy, original)
        self.assertIsNone(core.egress_settings({**legacy, "egress_ip": None}))

    def test_only_direct_egress_changes_and_private_destination_blocks_remain(self):
        state = {"api_port": 18001, "metrics_port": 18002}
        legacy = core.xray_template(state)
        fixed = core.xray_template({**state, "egress_ip": EGRESS})
        self.assertEqual(fixed["outbounds"][0]["sendThrough"], EGRESS)
        self.assertEqual(fixed["outbounds"][0]["streamSettings"], {"sockopt": {"domainStrategy": "ForceIPv4"}})
        self.assertEqual(fixed["outbounds"][0]["settings"]["finalRules"],
                         [{"action": "block", "ip": ["geoip:private"]}, {"action": "allow"}])
        fixed["outbounds"][0].pop("sendThrough")
        fixed["outbounds"][0].pop("streamSettings")
        self.assertEqual(fixed, legacy)
        self.assertEqual(core.xray_template({**state, "egress_ip": None}), legacy)

    def test_invalid_saved_egress_is_rejected_without_using_a_default(self):
        for value in (False, "", "localhost", [], "127.0.0.1", "224.0.0.1"):
            with self.subTest(value=value), self.assertRaises(core.NodeError):
                core.xray_template({"egress_ip": value})

    def test_panel_access_and_credentials_refresh_preserve_egress_and_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = PanelTransactionFixture(Path(temporary))
            fixture.state["egress_ip"] = EGRESS
            fixture._write(fixture.state_file, json.dumps(fixture.state))
            with fixture.active(), mock.patch.object(core, "render_vless_qr", return_value="fixture QR\n"):
                fixture.change("https")
                fixture.assert_identity_and_files(self)
                core.main(["credentials", "--refresh-file"])
                fixture.assert_identity_and_files(self)
                self.assertIn("Xray egress IPv4: " + EGRESS, fixture.access.read_text())
                self.assertIn("DNS resolution", fixture.access.read_text())

    def test_status_reports_fixed_or_legacy_mode_without_rewriting_state(self):
        for selection in ({}, {"egress_ip": EGRESS}):
            state = {"domain": DOMAIN, "bind_ip": INGRESS, "transport": "xhttp", "status": "failed",
                     "stage": "preflight", "release_version": core.RELEASE_VERSION, **selection}
            before = copy.deepcopy(state)
            output = io.StringIO()
            with mock.patch.object(core.os, "geteuid", return_value=0), \
                    mock.patch.object(core, "load_state", return_value=state), \
                    mock.patch.object(core, "runtime_state", side_effect=lambda value: value), \
                    mock.patch.object(core, "command", return_value=subprocess.CompletedProcess([], 3, "inactive\n", "")), \
                    mock.patch.object(core, "save_state", side_effect=AssertionError("State mutation")), \
                    contextlib.redirect_stdout(output):
                core.status()
            public = json.JSONDecoder().raw_decode(output.getvalue())[0]
            self.assertEqual(public["egress_ip"], selection.get("egress_ip"))
            self.assertEqual(public["egress_mode"], "fixed" if selection else "system-routing")
            self.assertEqual(state, before)


class EgressCLI(unittest.TestCase):
    def test_check_and_install_forward_selection(self):
        with mock.patch.object(core, "preflight", return_value={}) as preflight, contextlib.redirect_stdout(io.StringIO()):
            core.main(["check", "--domain", DOMAIN, "--bind-ip", INGRESS, "--egress-ip", EGRESS])
        preflight.assert_called_once_with(DOMAIN, INGRESS, reuse_stock_nginx=False, egress_ip=EGRESS)
        with mock.patch.object(core, "install") as install:
            core.main(["install", "--domain", DOMAIN, "--bind-ip", INGRESS, "--egress-ip", EGRESS,
                       "--acme-no-email", "--agree-tos"])
        args = install.call_args.args[0]
        self.assertEqual((args.bind_ip, args.egress_ip), (INGRESS, EGRESS))


if __name__ == "__main__":
    unittest.main()
