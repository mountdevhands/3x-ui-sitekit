#!/usr/bin/env python3
"""Bounded PTY wizard and synthetic DNS checks; never run a real installer."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import io
import json
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
import types
import unittest
from unittest import mock


PROJECT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT / "setup.sh"
DOMAIN = "node.example.test"
ADDRESS = "93.184.216.34"  # Synthetic interface/DNS fixture; never contacted.
SECOND_ADDRESS = "93.184.216.35"
SOURCE = SCRIPT.read_text(encoding="utf-8")
PYTHON_SOURCE = SOURCE.split("<<'SITEKIT_SETUP_PYTHON'\n", 1)[1].split("\nSITEKIT_SETUP_PYTHON\n", 1)[0]
DNS = types.ModuleType("sitekit_setup_dns_fixture")
exec(compile(PYTHON_SOURCE, str(SCRIPT) + ":embedded-python", "exec"), DNS.__dict__)


HARNESS = r'''
source "$1"
shift
ip() { return 99; }
setup_require_root() { :; }
setup_find_apt_backports() { printf '%s' "$TEST_APT_BACKPORTS"; }
setup_local_ipv4() { printf '%s\n' "${TEST_LOCAL_IPV4:-93.184.216.34}"; }
setup_check_egress() {
    printf 'egress:%s\n' "$1" >> "$TEST_TRACE"
    if [[ "$1" == "${TEST_EGRESS_REJECT:-}" ]]; then printf 'fixture source route unavailable\n' >&2; return 1; fi
    printf '%s\n' "$1"
}
setup_check_dns() {
    printf 'dns:%s%s\n' "$1" "${2:+:$2}" >> "$TEST_TRACE"
    if [[ "$1" == bad.example.test ]]; then printf 'fixture DNS mismatch\n' >&2; return 1; fi
    if [[ -n "${2:-}" && "$2" != 93.184.216.34 && "${TEST_SELECTED_DNS_MATCH:-0}" != 1 ]]; then
        printf 'fixture A record does not match selected ingress IP\n' >&2; return 1
    fi
    if [[ "${TEST_DNS_WARNING:-0}" == 1 ]]; then printf '%s\n' 'Warning: only Google provided a complete DNS answer.' >&2; fi
    printf '%s\n' "${2:-93.184.216.34}"
}
setup_download() {
    printf 'download\n' >> "$TEST_TRACE"
    printf '%s' 'untrusted synthetic bootstrap' > "$2"
    printf '%s' "$2" > "$TEST_TEMPFILE"
}
setup_run_bootstrap() {
    printf 'execute\n' >> "$TEST_TRACE"
    printf '%s\0' "$@" > "$TEST_ARGS"
    return "${TEST_CHILD_EXIT:-0}"
}
mktemp() { printf 'mktemp\n' >> "$TEST_TRACE"; command mktemp "$@"; }
if [[ "${TEST_VERIFY:-real}" == pass ]]; then setup_verify_bootstrap() { return 0; }; fi
setup_main "$@"
'''


FAKE_WHIPTAIL = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
args = sys.argv[1:]
widget = next((value[2:] for value in args if value in ('--menu', '--inputbox', '--yesno', '--msgbox', '--infobox')), '')
with Path(os.environ['TEST_DIALOG_CALLS']).open('a') as stream:
    stream.write(json.dumps({'widget': widget, 'argv': args}, ensure_ascii=False) + '\n')
if widget == 'infobox':
    raise SystemExit(0)
state = Path(os.environ['TEST_DIALOG_RESPONSES'])
responses = json.loads(state.read_text())
if not responses or responses[0][0] != widget:
    print('unexpected fake dialog call: ' + widget, file=sys.stderr)
    raise SystemExit(2)
expected, response, status = responses.pop(0)
state.write_text(json.dumps(responses))
print('[dialog:' + widget + ']', flush=True)
if response:
    os.write(int(args[args.index('--output-fd') + 1]), response.encode())
raise SystemExit(status)
"""


class WizardPTY(unittest.TestCase):
    def run_wizard(self, lines, *, arguments=("--dry-run",), verify="real", child_exit=0,
                   eof=False, interrupt="", choose_language=False, dialog=None, terminal="xterm-256color", dns_warning=False,
                   apt_backports="", local_ipv4=(ADDRESS,), egress_reject="", selected_dns_match=False):
        with tempfile.TemporaryDirectory(prefix="sitekit-wizard-test-") as temporary:
            root = Path(temporary)
            trace, args, tempfile_record = root / "trace", root / "args", root / "tempfile"
            env = {**os.environ, "TEST_TRACE": str(trace), "TEST_ARGS": str(args),
                   "TEST_TEMPFILE": str(tempfile_record), "TEST_VERIFY": verify,
                   "TEST_CHILD_EXIT": str(child_exit), "PYTHONDONTWRITEBYTECODE": "1", "TERM": terminal,
                   "TEST_APT_BACKPORTS": apt_backports, "TEST_DNS_WARNING": "1" if dns_warning else "0",
                   "TEST_LOCAL_IPV4": "\n".join(local_ipv4), "TEST_EGRESS_REJECT": egress_reject,
                   "TEST_SELECTED_DNS_MATCH": "1" if selected_dns_match else "0"}
            invocation = list(arguments)
            if "--lang" not in invocation and not choose_language:
                invocation[:0] = ["--lang", "en"]
            if "--ui" not in invocation:
                invocation[:0] = ["--ui", "dialog" if dialog is not None else "text"]
            calls_path = root / "dialog-calls"
            responses_path = root / "dialog-responses"
            if dialog is not None:
                binary = root / "bin"
                binary.mkdir()
                fake = binary / "whiptail"
                fake.write_text(FAKE_WHIPTAIL)
                fake.chmod(0o755)
                responses_path.write_text(json.dumps(dialog))
                env.update({"PATH": str(binary) + os.pathsep + env["PATH"],
                            "TEST_DIALOG_CALLS": str(calls_path),
                            "TEST_DIALOG_RESPONSES": str(responses_path)})
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            settings = termios.tcgetattr(slave)
            settings[3] &= ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, settings)
            def attach_terminal():
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            process = subprocess.Popen(["bash", "-c", HARNESS, "wizard-fixture", str(SCRIPT), *invocation],
                                       stdin=slave, stdout=slave, stderr=slave, env=env, preexec_fn=attach_terminal)
            os.close(slave)
            output = bytearray()
            try:
                if lines:
                    os.write(master, ("\n".join(lines) + "\n").encode())
                if eof:
                    os.write(master, b"\x04")
                deadline = time.monotonic() + 8
                sent_interrupt = False
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([master], [], [], 0.05)
                    if ready:
                        try:
                            chunk = os.read(master, 65536)
                        except OSError as exc:
                            if exc.errno == errno.EIO:
                                break
                            raise
                        if not chunk:
                            break
                        output.extend(chunk)
                    if interrupt and not sent_interrupt and interrupt.encode() in output:
                        os.write(master, b"\x03")  # Real foreground-terminal Ctrl-C.
                        sent_interrupt = True
                    if process.poll() is not None and not ready:
                        break
                if process.poll() is None:
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        self.fail("Wizard did not finish before the fixture deadline:\n" + output.decode(errors="replace"))
                result = process.returncode
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                os.close(master)
            actions = trace.read_text().splitlines() if trace.exists() else []
            argv = [item.decode() for item in args.read_bytes().split(b"\0")[:-1]] if args.exists() else []
            downloaded = Path(tempfile_record.read_text()) if tempfile_record.exists() else None
            if downloaded is not None:
                self.assertFalse(downloaded.parent.exists(), "Private temporary download directory was not removed")
            self.dialog_calls = [json.loads(line) for line in calls_path.read_text().splitlines()] if calls_path.exists() else []
            self.dialog_remaining = json.loads(responses_path.read_text()) if responses_path.exists() else []
            return result, output.decode(errors="replace"), actions, argv

    def test_defaults_preview_is_read_only_and_command_is_safely_quoted(self):
        status, output, actions, _ = self.run_wizard([DOMAIN, "owner@example.com", "", "", "", "y"])
        self.assertEqual(status, 0, output)
        self.assertEqual(actions, ["dns:" + DOMAIN])
        command = next(line.strip() for line in output.splitlines() if line.startswith("  bash "))
        arguments = shlex.split(command)
        self.assertEqual(arguments[:2], ["bash", "./install.sh"])
        for option, value in (("--panel-access", "ssh"), ("--site-theme", "auto"), ("--transport", "xhttp"),
                              ("--bind-ip", ADDRESS), ("--repository", "mountdevhands/3x-ui-sitekit")):
            self.assertEqual(arguments[arguments.index(option) + 1], value)
        self.assertIn("No files downloaded", output)
        self.assertIn("Release:", output)
        self.assertIn("Egress IPv4: (system routing)", output)
        self.assertNotIn("--egress-ip", arguments)

    def test_multi_ip_selects_distinct_egress_and_executes_once(self):
        status, output, actions, argv = self.run_wizard(
            [DOMAIN, "", "2", "owner@example.com", "", "", "", ""],
            arguments=(), verify="pass", local_ipv4=(ADDRESS, SECOND_ADDRESS))
        self.assertEqual(status, 0, output)
        self.assertEqual(argv.count("--bind-ip"), 1)
        self.assertEqual(argv[argv.index("--bind-ip") + 1], ADDRESS)
        self.assertEqual(argv.count("--egress-ip"), 1)
        self.assertEqual(argv[argv.index("--egress-ip") + 1], SECOND_ADDRESS)
        self.assertEqual(actions, ["dns:" + DOMAIN, "egress:" + SECOND_ADDRESS, "mktemp", "download", "execute"])
        self.assertIn("Ingress IPv4: " + ADDRESS, output)
        self.assertIn("Egress IPv4: " + SECOND_ADDRESS, output)
        self.assertIn("IPv6-only destinations will be unavailable", output)

    def test_multi_ip_preview_defaults_both_addresses_without_downloads(self):
        status, output, actions, argv = self.run_wizard(
            [DOMAIN, "", "", "owner@example.com", "", "", "", ""],
            local_ipv4=(ADDRESS, SECOND_ADDRESS))
        self.assertEqual(status, 0, output)
        self.assertEqual(actions, ["dns:" + DOMAIN, "egress:" + ADDRESS])
        self.assertEqual(argv, [])
        self.assertIn("--egress-ip " + ADDRESS, output)

    def test_multi_ip_ingress_mismatch_allows_reselection_and_never_uses_wrong_dns(self):
        status, output, actions, argv = self.run_wizard(
            [DOMAIN, "2", "i", "1", "2", "owner@example.com", "", "", "", ""],
            arguments=(), verify="pass", local_ipv4=(ADDRESS, SECOND_ADDRESS))
        self.assertEqual(status, 0, output)
        self.assertEqual(argv[argv.index("--bind-ip") + 1], ADDRESS)
        self.assertEqual(actions[:3], ["dns:" + DOMAIN, "dns:" + DOMAIN + ":" + SECOND_ADDRESS,
                                      "egress:" + SECOND_ADDRESS])
        self.assertIn("fixture A record does not match selected ingress IP", output)
        self.assertEqual(actions.count("execute"), 1)

    def test_multi_ip_changed_ingress_dns_reaches_bootstrap_and_mismatch_can_change_domain(self):
        status, output, actions, argv = self.run_wizard(
            [DOMAIN, "2", "1", "owner@example.com", "", "", "", ""],
            arguments=(), verify="pass", local_ipv4=(ADDRESS, SECOND_ADDRESS), selected_dns_match=True)
        self.assertEqual(status, 0, output)
        self.assertEqual(argv[argv.index("--bind-ip") + 1], SECOND_ADDRESS)
        self.assertEqual(argv[argv.index("--egress-ip") + 1], ADDRESS)
        status, output, actions, _ = self.run_wizard(
            [DOMAIN, "2", "c", "bad.example.test", "q"],
            arguments=(), local_ipv4=(ADDRESS, SECOND_ADDRESS))
        self.assertEqual(status, 0, output)
        self.assertEqual(actions, ["dns:" + DOMAIN, "dns:" + DOMAIN + ":" + SECOND_ADDRESS, "dns:bad.example.test"])

    def test_multi_ip_bad_route_can_reselect_or_cancel_before_downloads(self):
        for tail, expected in ((["q"], []), (["i", "1", "owner@example.com", "", "", "", ""], ["egress:" + ADDRESS])):
            status, output, actions, argv = self.run_wizard(
                [DOMAIN, "1", "2", *tail], local_ipv4=(ADDRESS, SECOND_ADDRESS), egress_reject=SECOND_ADDRESS)
            self.assertEqual(status, 0, output)
            self.assertEqual(actions, ["dns:" + DOMAIN, "egress:" + SECOND_ADDRESS, *expected])
            self.assertEqual(argv, [])
            self.assertIn("fixture source route unavailable", output)

    def test_multi_ip_cancel_escape_and_eof_never_start_installation(self):
        for lines, eof in (([DOMAIN, "\x1b"], False), ([DOMAIN], True), ([DOMAIN, "2", "q"], False)):
            status, output, actions, argv = self.run_wizard(
                lines, arguments=(), local_ipv4=(ADDRESS, SECOND_ADDRESS), eof=eof)
            self.assertIn(status, (0, 130), output)
            self.assertEqual(argv, [])
            self.assertNotIn("download", actions)
            self.assertNotIn("execute", actions)

    def test_multi_ip_dialog_menus_default_to_ingress_without_tab(self):
        dialogs = [
            ('msgbox', '', 0), ('inputbox', DOMAIN, 0),
            ('menu', ADDRESS, 0), ('menu', SECOND_ADDRESS, 0),
            ('inputbox', 'owner@example.com', 0), ('menu', 'ssh', 0),
            ('menu', 'auto', 0), ('menu', 'xhttp', 0), ('yesno', '', 0), ('msgbox', '', 0),
        ]
        status, output, actions, argv = self.run_wizard([], arguments=(), verify="pass", dialog=dialogs,
                                                       local_ipv4=(ADDRESS, SECOND_ADDRESS))
        self.assertEqual(status, 0, output)
        self.assertEqual(self.dialog_remaining, [])
        ip_menus = [call for call in self.dialog_calls if call['widget'] == 'menu'
                    and 'IPv4' in call['argv'][call['argv'].index('--menu') + 1]]
        self.assertEqual(len(ip_menus), 2)
        for call in ip_menus:
            options = call['argv']
            self.assertEqual(options[options.index('--default-item') + 1], ADDRESS)
            self.assertEqual(options[options.index('--menu') + 5:], [ADDRESS, '', SECOND_ADDRESS, ''])
        self.assertEqual(argv[argv.index('--egress-ip') + 1], SECOND_ADDRESS)
        self.assertEqual(actions.count('execute'), 1)

    def test_backports_requires_consent_is_in_review_and_reaches_only_confirmed_install(self):
        location = "/etc/apt/sources.list.d/ubuntu.sources (stanza at line 1)"
        status, output, actions, args = self.run_wizard(["n"], arguments=(), apt_backports=location)
        self.assertEqual((status, actions, args), (0, [], []))
        self.assertIn("outside the verified SiteKit package set", output)
        self.assertIn(location, output)
        answers = ["", DOMAIN, "owner@example.com", "", "", ""]
        for arguments, confirmation in ((('--dry-run',), ''), ((), 'n')):
            status, output, actions, args = self.run_wizard([*answers, confirmation], arguments=arguments,
                                                            apt_backports=location)
            self.assertEqual((status, actions, args), (0, ["dns:" + DOMAIN], []))
            self.assertIn("APT: back up sources and disable only resolute-backports", output)
            if arguments:
                self.assertIn("--disable-apt-backports", output)
        status, output, actions, args = self.run_wizard([*answers, ""], arguments=(), verify="pass",
                                                        apt_backports=location)
        self.assertEqual(status, 0, output)
        self.assertEqual(args.count("--disable-apt-backports"), 1)
        self.assertEqual(actions[-3:], ["mktemp", "download", "execute"])

    def test_https_allowlist_normalizes_deduplicates_and_keeps_actual_arguments(self):
        status, output, actions, argv = self.run_wizard(
            [DOMAIN, "owner@example.com", "https", "198.51.100.9/24,198.51.100.0/24 203.0.113.8", "palettes", "ws", "yes"],
            arguments=("--lang", "ru"), verify="pass")
        self.assertEqual(status, 0, output)
        self.assertEqual(actions, ["dns:" + DOMAIN, "mktemp", "download", "execute"])
        self.assertEqual([argv[index + 1] for index, item in enumerate(argv) if item == "--panel-allow"],
                         ["198.51.100.0/24", "203.0.113.8"])
        self.assertEqual(argv[argv.index("--transport") + 1], "ws")
        self.assertIn("без SSH-туннеля", output)

    def test_invalid_input_is_correctable_and_metacharacters_are_never_executed(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "must-not-exist"
            payload = "$(touch " + str(target) + ")"
            status, output, actions, _ = self.run_wizard([
                payload, DOMAIN, "owner@example.com;" + payload, "owner@example.com", "https",
                "198.51.100.7;" + payload, "198.51.100.7", "wrong-theme", "", "wrong-transport", "", "y",
            ])
            self.assertEqual(status, 0, output)
            self.assertFalse(target.exists())
            self.assertEqual(actions, ["dns:" + DOMAIN])
            self.assertIn("valid DNS name", output)
            self.assertIn("valid unquoted email", output)

    def test_blank_email_accepts_enter_or_returns_to_input_on_no(self):
        for consent, next_lines, expected in (("n", ["owner@example.com"], "--email owner@example.com"),
                                               ("", [], "--acme-no-email")):
            with self.subTest(consent=consent):
                status, output, actions, _ = self.run_wizard([DOMAIN, "", consent, *next_lines, "", "", "", "y"])
                self.assertEqual(status, 0, output)
                self.assertIn("WITHOUT an email address", output)
                self.assertIn(expected, output)
                self.assertNotIn(r"\x27", output)
                self.assertEqual(actions, ["dns:" + DOMAIN])

    def test_final_text_enter_no_eof_escape_and_interrupt(self):
        choices = [DOMAIN, 'owner@example.com', '', '', '']
        for lines, eof, expected in (([''], False, 0), (['n'], False, 0), ([], True, 130), (['\x1b'], False, 130)):
            with self.subTest(lines=lines, eof=eof):
                status, output, actions, argv = self.run_wizard([*choices, *lines], arguments=(), verify='pass', eof=eof)
                self.assertEqual(status, expected, output)
                self.assertEqual(actions.count('execute'), int(lines == ['']))
                self.assertEqual(argv.count('--agree-tos'), int(lines == ['']))
                self.assertIn('Install? [Y/n]', output)
                self.assertIn('By choosing Install, you agree to the Let’s Encrypt Subscriber Agreement:', output)
                self.assertNotIn('Do you agree to these terms?', output)
        status, output, actions, _ = self.run_wizard(choices, arguments=(), interrupt='Install? [Y/n]')
        self.assertEqual(status, 130, output)
        self.assertEqual(actions, ['dns:' + DOMAIN])

    def test_hash_mismatch_never_executes_and_child_status_is_propagated(self):
        lines = [DOMAIN, "owner@example.com", "", "", "", "y"]
        status, output, actions, argv = self.run_wizard(lines, arguments=())
        self.assertEqual(status, 1, output)
        self.assertNotIn("execute", actions)
        self.assertEqual(argv, [])
        self.assertIn("SHA-256 mismatch", output)
        status, output, actions, argv = self.run_wizard(lines, arguments=(), verify="pass", child_exit=37)
        self.assertEqual(status, 37, output)
        self.assertEqual(actions[-1], "execute")
        self.assertNotIn("Installed.", output)

    def test_dns_failure_allows_change_or_cancel_before_other_questions(self):
        status, output, actions, _ = self.run_wizard(["bad.example.test", "c", DOMAIN, "owner@example.com", "", "", "", "y"])
        self.assertEqual(status, 0, output)
        self.assertEqual(actions, ["dns:bad.example.test", "dns:" + DOMAIN])
        status, output, actions, _ = self.run_wizard(["bad.example.test", "q"], arguments=())
        self.assertEqual(status, 0, output)
        self.assertNotIn("Certificate email", output)
        self.assertEqual(actions, ["dns:bad.example.test"])


    def test_language_selection_defaults_to_english_and_numeric_menus_work(self):
        status, output, actions, _ = self.run_wizard(
            ['', DOMAIN, 'owner@example.com', '2', '', '4', '2', 'yes'], choose_language=True)
        self.assertEqual(status, 0, output)
        self.assertIn('English  [default]', output)
        self.assertIn('[1 / 6  Domain and DNS]', output)
        self.assertIn('[6 / 6  Review and install]', output)
        self.assertIn('--panel-access https', output)
        self.assertIn('--site-theme palettes', output)
        self.assertIn('--transport ws', output)
        self.assertEqual(actions, ['dns:' + DOMAIN])
        status, output, actions, _ = self.run_wizard(
            ['2', DOMAIN, 'owner@example.com', '', '', '', 'да'], choose_language=True)
        self.assertEqual(status, 0, output)
        self.assertIn('Настройте свой сервер', output)
        self.assertIn('[1 / 6  Домен и DNS]', output)

    def test_real_run_summary_does_not_show_shell_command(self):
        status, output, actions, argv = self.run_wizard(
            [DOMAIN, 'owner@example.com', '', '', '', 'y'], arguments=(), verify='pass')
        self.assertEqual(status, 0, output)
        self.assertNotIn('  bash ', output)
        self.assertNotIn('--agree-tos', output)
        self.assertEqual(actions[-1], 'execute')
        self.assertIn('--agree-tos', argv)

    def test_dialog_flow_uses_default_menu_items_and_install(self):
        dialogs = [
            ('menu', 'en', 0), ('msgbox', '', 0),
            ('inputbox', DOMAIN, 0), ('inputbox', 'owner@example.com', 0),
            ('menu', 'https', 0), ('inputbox', '', 0),
            ('menu', 'auto', 0), ('menu', 'xhttp', 0),
            ('yesno', '', 0), ('msgbox', '', 0),
        ]
        status, output, actions, argv = self.run_wizard([], arguments=(), verify='pass',
                                                       choose_language=True, dialog=dialogs)
        self.assertEqual(status, 0, output)
        self.assertEqual(self.dialog_remaining, [])
        self.assertEqual(actions, ['dns:' + DOMAIN, 'mktemp', 'download', 'execute'])
        self.assertEqual(argv[argv.index('--panel-access') + 1], 'https')
        self.assertNotIn('--panel-allow', argv)
        calls = self.dialog_calls
        self.assertEqual(calls[0]['widget'], 'menu')
        self.assertEqual(calls[0]['argv'][calls[0]['argv'].index('--default-item') + 1], 'en')
        self.assertTrue(any(call['widget'] == 'infobox' for call in calls))
        confirms = [call for call in calls if call['widget'] == 'yesno']
        self.assertEqual(len(confirms), 1)
        self.assertTrue(all('--defaultno' not in call['argv'] and '--scrolltext' not in call['argv'] for call in calls))
        self.assertEqual(confirms[0]['argv'][confirms[0]['argv'].index('--yes-button') + 1], 'Install')
        self.assertEqual(confirms[0]['argv'][confirms[0]['argv'].index('--no-button') + 1], 'Cancel')
        summary = confirms[-1]['argv'][confirms[-1]['argv'].index('--yesno') + 1]
        self.assertIn('HTTPS link in your browser', summary)
        self.assertIn('Any IP, with login and password', summary)
        self.assertIn('https://letsencrypt.org/repository/', summary)
        self.assertNotIn('bash ', summary)
        self.assertTrue(all('--default-item' not in call['argv'] or '--menu' in call['argv'] for call in calls))

    def test_dialog_explicit_russian_skips_language_and_cancel_or_escape_is_clean(self):
        for status_code, expected in ((1, 0), (255, 130), (130, 130)):
            with self.subTest(status=status_code):
                status, output, actions, argv = self.run_wizard([], arguments=('--lang', 'ru'),
                    dialog=[('msgbox', '', 0), ('inputbox', '', status_code)])
                self.assertEqual(status, expected, output)
                self.assertEqual(actions, [])
                self.assertEqual(argv, [])
                self.assertEqual(self.dialog_calls[0]['widget'], 'msgbox')
                self.assertIn('Добро пожаловать', ' '.join(self.dialog_calls[0]['argv']))
        status, output, actions, _ = self.run_wizard([], arguments=(), choose_language=True,
                                                   dialog=[('menu', '', 255)])
        self.assertEqual(status, 130, output)
        self.assertEqual(actions, [])

    def test_dialog_cancel_and_error_never_start_installation(self):
        dialogs = [
            ('msgbox', '', 0), ('inputbox', DOMAIN, 0), ('inputbox', 'owner@example.com', 0),
            ('menu', 'ssh', 0), ('menu', 'auto', 0), ('menu', 'xhttp', 0), ('yesno', '', 1),
        ]
        status, output, actions, _ = self.run_wizard([], arguments=(), dialog=dialogs)
        self.assertEqual(status, 0, output)
        self.assertEqual(actions, ['dns:' + DOMAIN])
        status, output, actions, _ = self.run_wizard([], arguments=(), dialog=[('msgbox', '', 2)])
        self.assertEqual(status, 2, output)
        self.assertEqual(actions, [])
        self.assertIn('--ui text', output)

    def test_dialog_success_screen_escape_keeps_install_success_and_instructions(self):
        dialogs = [
            ('msgbox', '', 0), ('inputbox', DOMAIN, 0), ('inputbox', 'owner@example.com', 0),
            ('menu', 'ssh', 0), ('menu', 'auto', 0), ('menu', 'xhttp', 0),
            ('yesno', '', 0), ('yesno', '', 0), ('msgbox', '', 255),
        ]
        status, output, actions, _ = self.run_wizard([], arguments=(), verify='pass', dialog=dialogs)
        self.assertEqual(status, 0, output)
        self.assertEqual(actions[-1], 'execute')
        self.assertIn('cat /root/https-node-access.txt', output)
        self.assertNotIn('No installation was started', output)

    def test_dns_warning_is_shown_and_does_not_corrupt_bind_ip(self):
        status, output, actions, argv = self.run_wizard(
            [DOMAIN, 'owner@example.com', '', '', '', 'y'],
            arguments=(), verify='pass', dns_warning=True)
        self.assertEqual(status, 0, output)
        self.assertIn('only Google', output)
        self.assertEqual(argv[argv.index('--bind-ip') + 1], ADDRESS)


    def test_dialog_unavailable_terminal_and_auto_fallback(self):
        status, output, actions, _ = self.run_wizard([], arguments=('--ui', 'dialog'),
                                                   terminal='dumb', dialog=[])
        self.assertEqual(status, 2, output)
        self.assertEqual(actions, [])
        self.assertIn('72 columns by 22 rows', output)
        status, output, actions, _ = self.run_wizard(
            [DOMAIN, 'owner@example.com', '', '', '', 'y'],
            arguments=('--ui', 'auto', '--dry-run'), terminal='dumb', dialog=[])
        self.assertEqual(status, 0, output)
        self.assertEqual(self.dialog_calls, [])
        self.assertIn('[1 / 6  Domain and DNS]', output)
        self.assertEqual(actions, ['dns:' + DOMAIN])


@unittest.skipUnless(shutil.which('whiptail'), 'requires the system whiptail executable')
class RealWhiptailPTY(unittest.TestCase):
    """Exercise the native widgets at 72x22, with no downloads or installer execution."""

    def read_frame(self, master, transcript, markers=(), *, timeout=4):
        frame = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not select.select([master], [], [], 0.05)[0]:
                continue
            try:
                chunk = os.read(master, 65536)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            frame.extend(chunk)
            transcript.extend(chunk)
            if any(marker in frame for marker in markers):
                break
        return bytes(frame)

    def run_at_install(self, action):
        with tempfile.TemporaryDirectory(prefix='sitekit-whiptail-') as temporary:
            trace = Path(temporary) / 'trace'
            args = Path(temporary) / 'args'
            location = '/etc/apt/sources.list.d/ubuntu.sources (stanza at line 1)'
            env = {**os.environ, 'TERM': 'xterm-256color', 'LC_ALL': 'C.UTF-8',
                   'TEST_TRACE': str(trace), 'TEST_ARGS': str(args), 'TEST_VERIFY': 'pass',
                   'TEST_TEMPFILE': str(Path(temporary) / 'tempfile'), 'TEST_APT_BACKPORTS': location}
            if action == 'error':
                real_whiptail = shlex.quote(shutil.which('whiptail'))
                binary = Path(temporary) / 'whiptail'
                binary.write_text(f"""#!/usr/bin/env bash
if [[ "$*" == *'--yes-button Install --no-button Cancel --yesno '* ]]; then
    printf 'dialog-error\\n' >> "$TEST_TRACE"
    exec {real_whiptail} --yesno 'Fixture dialog error' invalid 68
fi
exec {real_whiptail} "$@"
""")
                binary.chmod(0o755)
                env['PATH'] = temporary + os.pathsep + env['PATH']
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 22, 72, 0, 0))

            def attach_terminal():
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

            process = subprocess.Popen(['bash', '-c', HARNESS, 'wizard-fixture', str(SCRIPT), '--ui', 'dialog'],
                                       stdin=slave, stdout=slave, stderr=slave, env=env, preexec_fn=attach_terminal)
            os.close(slave)
            enter, down, right = b'\r', b'\x1bOB', b'\x1bOC'
            transcript = bytearray()

            def wait_for(marker, *, allow_exit=False):
                markers = (marker,) if isinstance(marker, bytes) else marker
                frame = self.read_frame(master, transcript, markers)
                if any(value in frame for value in markers):
                    return frame
                if allow_exit:
                    # The PTY may close just before waitpid reports the child exit.
                    process.wait(timeout=2)
                    return frame
                self.fail(f'Missing {marker!r} in whiptail output: {bytes(transcript)!r}')

            try:
                for marker, keys in (
                    (b'English', enter), (b'Esc cancels.', enter),
                    (b'disable only resolute-backports', enter),
                    (b'Enter the name visitors', DOMAIN.encode() + enter),
                    (b'Certificate email', b'owner@example.com' + enter),
                    (b'How would you like', down + enter),
                    (b'Allowed client IPs', enter),
                    (b'Choose the theme', down + enter),
                    (b'Choose the VLESS', down + enter),
                ):
                    wait_for(marker)
                    os.write(master, keys)
                # Minimum-size terminals may show review details on Next pages.
                # Enter advances those pages; it must not skip the final Install screen.
                frame = wait_for(b'Review and install', allow_exit=action == 'error')
                if b'Review and install' in frame:
                    frame = frame[frame.rindex(b'Review and install'):]
                review = bytearray()
                while True:
                    if b'<Next>' not in frame and b'<Cancel>' not in frame:
                        frame += wait_for((b'<Next>', b'<Cancel>'), allow_exit=action == 'error')
                    review.extend(frame)
                    if b'<Cancel>' in frame or process.poll() is not None:
                        break
                    self.assertIn(b'<Next>', frame)
                    os.write(master, enter)
                    frame = wait_for((b'<Next>', b'<Cancel>'), allow_exit=action == 'error')
                if action != 'error':
                    # These are native screen bytes, before the final confirmation.
                    frame = bytes(review)
                    for visible in (b'Review and install', DOMAIN.encode(), ADDRESS.encode(), b'owner@example.com',
                                    b'HTTPS link in your browser', b'Any IP, with login and password',
                                    b'Website: generative', b'Transport: ws', location.encode(),
                                    b'disable only resolute-backports', b'By choosing Install',
                                    b'Subscriber', b'Agreement:', b'https://letsencrypt.org/repository/', b'<Install>'):
                        self.assertIn(visible, frame)
                    self.assertEqual(trace.read_text().splitlines(), ['dns:' + DOMAIN])
                if action == 'eof':
                    os.close(master)
                    master = -1
                elif action != 'error':
                    os.write(master, {'install': enter, 'no': right + enter, 'escape': b'\x1b', 'interrupt': b'\x03'}[action])
                if action == 'install':
                    wait_for(b'<Next>')
                    os.write(master, enter)
                result = process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                if master != -1:
                    os.close(master)
            actions = trace.read_text().splitlines()
            argv = args.read_bytes().decode().split('\0')[:-1] if args.exists() else []
            return result, actions, argv

    def test_english_72x22_without_tab(self):
        status, actions, argv = self.run_at_install('install')
        self.assertEqual(status, 0)
        self.assertEqual(actions, ['dns:' + DOMAIN, 'mktemp', 'download', 'execute'])
        for option, value in (('--panel-access', 'https'), ('--site-theme', 'generative'), ('--transport', 'ws')):
            self.assertEqual(argv[argv.index(option) + 1], value)
        self.assertEqual(argv.count('--agree-tos'), 1)
        self.assertEqual(argv.count('--disable-apt-backports'), 1)

    def test_cancel_escape_eof_interrupt_and_error_stop_before_installation(self):
        for action in ('no', 'escape', 'eof', 'interrupt', 'error'):
            with self.subTest(action=action):
                status, actions, argv = self.run_at_install(action)
                self.assertEqual(status == 0, action == 'no')
                self.assertEqual(actions, ['dns:' + DOMAIN] + (['dialog-error'] if action == 'error' else []))
                self.assertEqual(argv, [])

    def run_ip_menus(self, language, selections, expected, *, single=False):
        # Stop just before the certificate prompt and report the values returned by
        # the real wizard. DNS and route lookups still use the standard fixture.
        harness = HARNESS.replace('setup_main "$@"', r'''
eval "$(declare -f setup_input | sed '1s/setup_input/setup_original_input/')"
setup_input() {
    if [[ "$1" == 'Certificate email'* ]]; then
        printf '\nSELECTED:%s:%s\n' "$bind_ip" "$egress_ip"
        exit 0
    fi
    setup_original_input "$@"
}
setup_main "$@"
''')
        with tempfile.TemporaryDirectory(prefix='sitekit-whiptail-ip-') as temporary:
            trace = Path(temporary) / 'trace'
            args = Path(temporary) / 'args'
            locale = 'en_US.UTF-8' if sys.platform == 'darwin' else 'C.UTF-8'
            env = {**os.environ, 'TERM': 'xterm-256color', 'LC_ALL': locale,
                   'TEST_TRACE': str(trace), 'TEST_ARGS': str(args), 'TEST_APT_BACKPORTS': '',
                   'TEST_LOCAL_IPV4': ADDRESS if single else f'{ADDRESS}\n{SECOND_ADDRESS}', 'TEST_SELECTED_DNS_MATCH': '1'}
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 22, 72, 0, 0))
            process = subprocess.Popen(['bash', '-c', harness, 'wizard-fixture', str(SCRIPT), '--ui', 'dialog', '--lang', language],
                                       stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True)
            os.close(slave)
            capture = bytearray()

            def wait_for(marker):
                marker = marker.encode()
                frame = self.read_frame(master, capture, (marker,), timeout=6)
                self.assertIn(marker, frame, bytes(capture))
                return frame

            next_button, cancel_button = (('<Далее>', '<Отмена>') if language == 'ru' else ('<Next>', '<Cancel>'))
            titles = ('Входной IPv4', 'Выходной IPv4') if language == 'ru' else ('Ingress IPv4', 'Egress IPv4')
            try:
                wait_for(next_button)
                os.write(master, b'\r')
                wait_for(cancel_button)
                os.write(master, DOMAIN.encode() + b'\r')
                for title, keys in zip(titles, selections):
                    frame = wait_for(cancel_button)
                    self.assertIn(title.encode(), frame)
                    frame = frame[frame.index(title.encode()):]
                    for address in (ADDRESS, SECOND_ADDRESS):
                        self.assertEqual(frame.count(address.encode()), 1, frame)
                    os.write(master, keys)
                output = self.read_frame(master, capture, timeout=6)
                status = process.wait(timeout=2)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                os.close(master)
            self.assertFalse(args.exists())
            actions = trace.read_text().splitlines()
            if expected is None:
                self.assertEqual(status, 130 if selections[-1] == b'\x1b' else 0, output)
                self.assertEqual(actions, ['dns:' + DOMAIN])
                self.assertNotIn(b'SELECTED:', output)
            else:
                self.assertEqual(status, 0, output)
                self.assertIn(f'SELECTED:{expected[0]}:{expected[1]}'.encode(), output.splitlines())
                if single:
                    self.assertEqual(actions, ['dns:' + DOMAIN])
                    for title in titles:
                        self.assertNotIn(title.encode(), output)

    def test_ip_menus_72x22_english_and_russian(self):
        enter = b'\r'
        cancel = b'\t\t\r'  # Advance through Next to Cancel from the focused list.
        for language in ('en', 'ru'):
            for name, keys, expected in (
                ('default', (enter, enter), (ADDRESS, ADDRESS)),
                ('select', (b'\x1bOB' + enter, b'\x1bOA' + enter), (SECOND_ADDRESS, ADDRESS)),
                ('cancel ingress', (cancel,), None),
                ('cancel egress', (enter, cancel), None),
                ('one address', (), (ADDRESS, '')),
            ):
                with self.subTest(language=language, scenario=name):
                    self.run_ip_menus(language, keys, expected, single=name == 'one address')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'native Esc check requires a Linux terminal')
    def test_ip_menu_escape_on_linux(self):
        for language in ('en', 'ru'):
            for menu, keys in (('ingress', (b'\x1b',)), ('egress', (b'\r', b'\x1b'))):
                with self.subTest(language=language, menu=menu):
                    self.run_ip_menus(language, keys, None)


class SyntheticDNS(unittest.TestCase):
    def response(self, kind, records=(), *, status=0, owner=DOMAIN):
        number = 1 if kind == "A" else 28
        return {"Status": status, "TC": False, "Question": [{"name": DOMAIN + ".", "type": number}],
                "Answer": [{"name": owner + ".", "type": number, "data": address} for address in records]}

    def run_dns(self, replies, *, local=(ADDRESS, "172.17.0.1"), selected=None):
        calls = []
        def open_response(request, timeout):
            self.assertEqual(timeout, 5)
            url = DNS.urllib.parse.urlsplit(request.full_url)
            self.assertEqual(url.scheme, "https")
            query = DNS.urllib.parse.parse_qs(url.query)
            self.assertEqual(query["name"], [DOMAIN + "."])
            provider = "Cloudflare" if url.hostname == "cloudflare-dns.com" else "Google"
            key = (provider, query["type"][0])
            calls.append(key)
            result = replies[key]
            if isinstance(result, BaseException):
                raise result
            return io.BytesIO(json.dumps(result).encode())
        opener = mock.Mock(open=mock.Mock(side_effect=open_response))
        interface_json = json.dumps([{"addr_info": [{"family": "inet", "local": value}]} for value in local])
        warning = io.StringIO()
        with mock.patch.object(DNS.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, interface_json, "")) as inspect, \
                mock.patch.object(DNS.urllib.request, "build_opener", return_value=opener), contextlib.redirect_stderr(warning):
            result = DNS.check_dns(DOMAIN, "en", selected)
        inspect.assert_called_once_with(["ip", "-j", "-4", "addr", "show", "scope", "global"],
                                        capture_output=True, text=True, check=True, timeout=5)
        return result, warning.getvalue(), calls

    def positive(self):
        return {(provider, kind): self.response(kind, [ADDRESS] if kind == "A" else [])
                for provider in ("Cloudflare", "Google") for kind in ("A", "AAAA")}

    def test_public_interface_matches_and_private_docker_address_is_ignored(self):
        result, warning, calls = self.run_dns(self.positive())
        self.assertEqual(result, ADDRESS)
        self.assertEqual(warning, "")
        self.assertEqual(len(calls), 4)

    def test_selected_ingress_must_match_dns_even_if_both_addresses_are_local(self):
        self.assertEqual(self.run_dns(self.positive(), local=(ADDRESS, SECOND_ADDRESS), selected=ADDRESS)[0], ADDRESS)
        with self.assertRaisesRegex(DNS.DNSRejected, "selected ingress IPv4"):
            self.run_dns(self.positive(), local=(ADDRESS, SECOND_ADDRESS), selected=SECOND_ADDRESS)
        with self.assertRaisesRegex(DNS.DNSRejected, "no longer assigned"):
            self.run_dns(self.positive(), selected=SECOND_ADDRESS)

    def test_candidates_are_public_deduplicated_and_skip_down_interfaces(self):
        interfaces = [
            {"flags": ["UP"], "addr_info": [{"family": "inet", "local": value} for value in (
                SECOND_ADDRESS, ADDRESS, ADDRESS, "127.0.0.1", "172.17.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0")]},
            {"flags": ["BROADCAST"], "addr_info": [{"family": "inet", "local": "8.8.8.8"}]},
        ]
        result = subprocess.CompletedProcess([], 0, json.dumps(interfaces), "")
        with mock.patch.object(DNS.subprocess, "run", return_value=result):
            self.assertEqual(DNS.public_local_ipv4(), {ADDRESS, SECOND_ADDRESS})
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                DNS.main(["ipv4", "en"])
            self.assertEqual(output.getvalue(), ADDRESS + "\n" + SECOND_ADDRESS + "\n")

    def test_egress_route_check_is_bounded_read_only_and_rejects_bad_routes(self):
        route = {"dst": "1.1.1.1", "dev": "eth0", "from": SECOND_ADDRESS, "prefsrc": ADDRESS, "flags": []}
        with mock.patch.object(DNS, "checked_public_local_ipv4", return_value={ADDRESS, SECOND_ADDRESS}), \
                mock.patch.object(DNS.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps([route]), "")) as inspect:
            self.assertEqual(DNS.check_egress(SECOND_ADDRESS, "en"), SECOND_ADDRESS)
            inspect.assert_called_once_with(["ip", "-j", "-4", "route", "get", "1.1.1.1", "from", SECOND_ADDRESS],
                                            capture_output=True, text=True, check=False, timeout=10)
        for bad in ([], {}, [None], [route, route], [{**route, "type": "blackhole"}], [{**route, "dev": "lo"}],
                    [{**route, "flags": ["linkdown"]}], [{**route, "from": ADDRESS}], [{**route, "dst": "8.8.8.8"}]):
            with self.subTest(route=bad), mock.patch.object(DNS, "checked_public_local_ipv4", return_value={SECOND_ADDRESS}), \
                    mock.patch.object(DNS.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(bad), "")):
                with self.assertRaisesRegex(DNS.DNSRejected, "No usable IPv4 route"):
                    DNS.check_egress(SECOND_ADDRESS, "en")
        with mock.patch.object(DNS, "checked_public_local_ipv4", return_value={ADDRESS}), mock.patch.object(DNS.subprocess, "run") as inspect:
            with self.assertRaisesRegex(DNS.DNSRejected, "currently assigned"):
                DNS.check_egress(SECOND_ADDRESS, "en")
            inspect.assert_not_called()

    def test_unavailable_resolver_requires_one_complete_pair_and_warns(self):
        replies = self.positive()
        replies.update({("Cloudflare", kind): TimeoutError() for kind in ("A", "AAAA")})
        result, warning, _ = self.run_dns(replies)
        self.assertEqual(result, ADDRESS)
        self.assertIn("only Google", warning)
        replies.update({("Google", kind): TimeoutError() for kind in ("A", "AAAA")})
        with self.assertRaisesRegex(DNS.DNSRejected, "Neither resolver"):
            self.run_dns(replies)

    def test_mismatch_aaaa_and_nxdomain_are_not_hidden_by_other_success_or_timeout(self):
        for bad, phrase in ((self.response("A", ["8.8.8.8"]), "server IPv4"),
                            (self.response("A", status=3), "NXDOMAIN")):
            replies = self.positive()
            replies[("Google", "A")] = bad
            replies[("Google", "AAAA")] = TimeoutError()
            with self.subTest(phrase=phrase), self.assertRaisesRegex(DNS.DNSRejected, phrase):
                self.run_dns(replies)
        replies = self.positive()
        replies[("Google", "A")] = TimeoutError()
        replies[("Google", "AAAA")] = self.response("AAAA", ["2001:db8::1"])
        with self.assertRaisesRegex(DNS.DNSRejected, "remove AAAA"):
            self.run_dns(replies)

    def test_question_truncation_unrelated_answers_and_cname_are_checked(self):
        for change in ({"TC": True}, {"TC": 0}, {"TC": None}, {"Question": [{"name": "other.test.", "type": 1}]}):
            replies = self.positive()
            replies[("Cloudflare", "A")] = {**self.response("A", [ADDRESS]), **change}
            replies[("Google", "A")] = TimeoutError()
            with self.subTest(change=change), self.assertRaisesRegex(DNS.DNSRejected, "Neither resolver"):
                self.run_dns(replies)
        replies = self.positive()
        replies[("Google", "A")] = self.response("A", [ADDRESS], owner="unrelated.example.test")
        with self.assertRaisesRegex(DNS.DNSRejected, "exactly one"):
            self.run_dns(replies)
        replies = self.positive()
        for provider in ("Cloudflare", "Google"):
            reply = self.response("A", [ADDRESS], owner="alias.example.test")
            reply["Answer"].append({"name": DOMAIN + ".", "type": 5, "data": "alias.example.test."})
            replies[(provider, "A")] = reply
        self.assertEqual(self.run_dns(replies)[0], ADDRESS)

    def test_deadline_is_not_mislabeled_as_resolver_failure_or_nxdomain(self):
        with mock.patch.object(DNS, "check_dns_queries", side_effect=DNS.DNSDeadline()):
            with self.assertRaisesRegex(DNS.DNSRejected, "exceeded 30 seconds"):
                DNS.check_dns(DOMAIN, "en")


if __name__ == "__main__":
    unittest.main()
