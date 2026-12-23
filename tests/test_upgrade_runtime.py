"""Offline guards for the standalone v0.3.2 upgrade and recovery commands."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import installer_core as core


class RuntimeUpgrade(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.archive = self.root / "archive"
        self.archive.write_bytes(b"fixture")
        self.state = dict(app_version="0.3.2", domain="node.example.test", cert_name="node.example.test",
                          status="ready", stage="complete", created_utc="2026-12-19", bind_ip="93.184.216.34",
                          egress_ip="93.184.216.35", transport="xhttp", inbound_port=1234, panel_port=2345,
                          service_uid=os.getuid(), service_gid=os.getgid(), certbot_backend="managed-venv",
                          nginx_openssl="managed", release_version=core.SECURITY_031_BUNDLE[0],
                          release_sha256=core.SECURITY_031_BUNDLE[1])
        self.base = ["--confirm-domain", self.state["domain"]]
        self.update = ["update-runtime", *self.base, "--release-archive", str(self.archive)]
        self.checkpoint = self.root / ("runtime-" + "a" * 24)
        self.rollback = ["rollback-runtime", *self.base, "--checkpoint", self.checkpoint.name]
        self.patch = lambda target, key, **kw: stack.enter_context(mock.patch.object(target, key, **kw))
        self.patch(core, "ETC", new=self.root)
        self.patch(core, "OPT", new=self.root)
        self.patch(core, "DATA", new=self.root / "data")
        self.patch(core, "CHECKPOINT_ROOT", new=self.root)
        self.patch(core.os, "geteuid", return_value=0)
        self.patch(core.pwd, "getpwnam", return_value=mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid()))
        self.patch(core, "_panel_maintenance_lock", side_effect=contextlib.nullcontext)
        self.patch(core, "_panel_safe_parent")
        self.mounts = self.patch(core, "_runtime_layout")
        self.patch(core, "_panel_private_file", side_effect=lambda p: b"" if p == core.STATE_FILE else p.read_bytes())
        self.patch(core, "load_state", return_value=self.state)
        self.policy = self.patch(core, "_runtime_policy")
        self.stop = self.patch(core, "_runtime_stop")
        self.live = self.patch(core, "_runtime_live")
        self.command = self.patch(core, "command", side_effect=AssertionError("unexpected external command"))

    def reject(self, args):
        with self.assertRaises((core.NodeError, OSError)):
            core.main(args)
        self.stop.assert_not_called()
        self.command.assert_not_called()

    def test_domain_and_stage_before_any_command(self):
        self.reject(["update-runtime", "--confirm-domain", "wrong.example.test", *self.update[-2:]])
        self.state["stage"] = "installing"
        self.reject(self.update)
        self.policy.assert_not_called()

    def test_unknown_installed_release(self):
        self.state["release_sha256"] = "0" * 64
        self.reject(self.update)
        self.policy.assert_not_called()

    def test_stale_policy_forbids_both_paths(self):
        self.policy.side_effect = core.NodeError("STALE")
        self.reject(self.update)
        self.reject(self.rollback)
        self.assertEqual(self.policy.call_count, 2)

    def test_bad_archive_and_pending_rejected(self):
        self.reject(self.update)
        self.patch(core, "verify_digest")
        (self.root / "runtime-pending.json").write_text("{}")
        self.reject(self.update)
        self.live.assert_not_called()

    def test_wrong_version_rejected_before_stopping(self):
        self.patch(core, "verify_digest")
        self.state["app_version"] = "0.3.1"
        self.reject(self.update)
        self.live.assert_not_called()

    def test_mount_preflight_runs_before_both_operations(self):
        self.mounts.side_effect = core.NodeError("mount")
        self.reject(self.update)
        self.reject(self.rollback)
        self.assertEqual(self.mounts.call_count, 2)
        self.policy.assert_not_called()

    def test_verified_fresh_install_noop_checks_live_pair(self):
        self.patch(core, "verify_digest")
        self.state.update(app_version=core.APP_VERSION, release_version=core.RELEASE_VERSION,
                          release_sha256=core.RELEASE_SHA256)
        core.main(self.update)
        self.live.assert_called_once_with(self.state, core.RUNTIME_040)
        self.stop.assert_not_called()
        self.reject(self.rollback)

    def test_checkpoint_name_must_be_opaque_id(self):
        for name in ("..", "/root/path", "runtime-" + "A" * 24, "runtime-" + "0" * 23):
            with self.assertRaises(core.NodeError):
                core._runtime_checkpoint(name)

    def test_private_tree_rejects_links_and_open_permissions(self):
        core.DATA.mkdir(mode=0o700)
        path = core.DATA / "db"
        path.symlink_to(self.archive)
        with self.assertRaises(core.NodeError):
            core._runtime_tree(core.DATA, self.state)
        path.unlink()
        os.link(self.archive, path)
        path.chmod(0o600)
        with self.assertRaises(core.NodeError):
            core._runtime_tree(core.DATA, self.state)
        path.unlink()
        path.write_bytes(b"x")
        path.chmod(0o644)
        with self.assertRaises(core.NodeError):
            core._runtime_tree(core.DATA, self.state)

    def test_missing_or_changed_snapshot_fails_before_stop(self):
        self.patch(core, "_runtime_checkpoint", return_value=self.checkpoint)
        data = self.checkpoint / "data"
        (data / "xray").mkdir(mode=0o700, parents=True)
        data.chmod(0o700)
        files = (self.checkpoint / "x-ui", data / "xray/xray-linux-amd64", data / "db")
        for path in files:
            path.write_bytes(path.name.encode())
            path.chmod(0o600)
        self.patch(core, "RUNTIME_032", new=tuple(hashlib.sha256(p.read_bytes()).hexdigest() for p in files[:2]))
        record = {"checkpoint": self.checkpoint.name, "node": core._runtime_binding(self.state),
                  "source": core.SECURITY_031_BUNDLE[1], "target": core.RELEASE_SHA256,
                  "data_sha256": core._runtime_tree(data, self.state)}
        (self.root / "runtime-pending.json").write_text(json.dumps(record))
        self.reject(self.rollback)
        (self.checkpoint / "record.json").write_text(json.dumps(record))
        core._runtime_verify_snapshot(self.checkpoint, self.state, record)
        self.state["egress_ip"] = "93.184.216.36"
        self.reject(self.rollback)
        self.state["egress_ip"] = "93.184.216.35"
        files[-1].write_bytes(b"changed")
        self.reject(self.rollback)

    def test_pending_recovery_uses_bound_record(self):
        self.patch(core, "_runtime_checkpoint", return_value=self.checkpoint)
        restore = self.patch(core, "_runtime_restore")
        (self.root / "runtime-pending.json").write_text('{"sample":true}')
        core.main(self.rollback)
        restore.assert_called_once_with(self.checkpoint, self.state, {"sample": True})

    def test_free_space_combines_directories_on_same_volume(self):
        self.patch(core.shutil, "disk_usage", return_value=mock.Mock(free=16 * 1024**2 + 99))
        with self.assertRaises(core.NodeError):
            core._runtime_space((self.root, 50), (self.root, 50))


class RuntimeMounts(unittest.TestCase):
    def test_rejects_same_device_binds_and_descendants(self):
        with mock.patch.object(core, "DATA", new=Path("/var/lib/https-node")), \
                mock.patch.object(Path, "is_symlink", return_value=False):
            root = b"22 1 8:1 / / rw - ext4 /dev/vda1 rw\n"
            entry = b"30 22 8:1 /other /var/lib/https-node%s rw - ext4 /dev/vda1 rw\n"
            with mock.patch.object(Path, "read_bytes", return_value=root + entry % b"-other"):
                core._runtime_layout()
            for value in (b"", b"invalid", root + entry % b"", root + entry % b"/panel"):
                with mock.patch.object(Path, "read_bytes", return_value=value), self.assertRaises(core.NodeError):
                    core._runtime_layout()


if __name__ == "__main__":
    unittest.main()
