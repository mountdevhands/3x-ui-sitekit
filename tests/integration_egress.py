#!/usr/bin/env python3
"""Bounded real-Xray source-address checks using loopback destinations only.

No root, DNS, external network, installed services, or Python dependencies are
needed. Uses the real generated template and bypasses only its public-address
validator for loopback fixtures. Private destination blocks are checked before
adding narrow test-only allow rules for the observing endpoints.

Usage: python3 tests/integration_egress.py --xray /path/to/xray-linux-amd64
       Add --module dist/https-node.py to verify the generated standalone.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock


sys.dont_write_bytecode = True
PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))
INGRESS = "127.0.0.1"
TARGET = "127.0.0.3"
PAYLOAD = b"sitekit-egress-loopback-proof\n"


def load_installer(path):
    if path is None:
        import installer_core
        return installer_core
    spec = importlib.util.spec_from_file_location("sitekit_egress_subject", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Cannot load the supplied standalone module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def read_exact(connection, length):
    result = b""
    while len(result) < length:
        chunk = connection.recv(length - len(result))
        if not chunk:
            raise OSError("Unexpected end of SOCKS stream")
        result += chunk
    return result


def address_bytes(address, port):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return bytes([4 if family == socket.AF_INET6 else 1]) + socket.inet_pton(family, address) + struct.pack("!H", port)


def socks_request(connection, command, address, port):
    connection.sendall(b"\x05\x01\x00")
    assert read_exact(connection, 2) == b"\x05\x00", "SOCKS authentication failed"
    connection.sendall(bytes([5, command, 0]) + address_bytes(address, port))
    header = read_exact(connection, 4)
    if header[:3] != b"\x05\x00\x00":
        raise OSError("SOCKS connection was rejected")
    assert header[3] in (1, 4), "Unexpected SOCKS bound-address family"
    family, length = (socket.AF_INET, 4) if header[3] == 1 else (socket.AF_INET6, 16)
    bound = socket.inet_ntop(family, read_exact(connection, length))
    return bound, struct.unpack("!H", read_exact(connection, 2))[0]


def endpoint(network, address=TARGET):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    item = socket.socket(family, network)
    try:
        item.bind((address, 0))
        item.settimeout(4)
        if network == socket.SOCK_STREAM:
            item.listen(1)
        return item
    except BaseException:
        item.close()
        raise


@contextlib.contextmanager
def xray_running(args, module, work, source, allowed):
    # Reserve distinct ports together; release immediately before Xray starts.
    with contextlib.ExitStack() as reservations:
        sockets = [reservations.enter_context(endpoint(socket.SOCK_STREAM, INGRESS)) for _ in range(3)]
        api_port, metrics_port, proxy_port = [item.getsockname()[1] for item in sockets]
    state = {"api_port": api_port, "metrics_port": metrics_port}
    if source is not None:
        state["egress_ip"] = source
        # TEST ONLY: deployment preflight rejects all these non-public sources.
        with mock.patch.object(module, "egress_settings", return_value=source):
            config = module.xray_template(state)
    else:
        config = module.xray_template(state)
    direct = next(item for item in config["outbounds"] if item["tag"] == "direct")
    private = {"action": "block", "ip": ["geoip:private"]}
    assert private in direct["settings"]["finalRules"], "Production private-target protection is missing"
    assert any(rule.get("ip") == ["geoip:private"] and rule.get("outboundTag") == "blocked"
               for rule in config["routing"]["rules"]), "Production private routing rule is missing"
    if source is None:
        assert "sendThrough" not in direct and "streamSettings" not in direct, "Legacy template changed"
    else:
        assert direct["sendThrough"] == source, "Generated egress binding is wrong"
        assert direct["streamSettings"]["sockopt"]["domainStrategy"] == "ForceIPv4"
    # Only the named endpoint and port are admitted; all original blocks remain.
    for address, port in allowed:
        cidr = address + ("/128" if ":" in address else "/32")
        direct["settings"]["finalRules"].insert(0, {"action": "allow", "ip": [cidr], "port": str(port)})
        config["routing"]["rules"].insert(0, {"type": "field", "ip": [cidr], "port": str(port), "outboundTag": "direct"})
    config["inbounds"].append({"tag": "loopback-fixture", "listen": INGRESS, "port": proxy_port,
                               "protocol": "socks", "settings": {"auth": "noauth", "udp": True, "ip": INGRESS}})
    config["log"] = {"loglevel": "warning"}
    config_path, log_path = work / "config.json", work / "xray.log"
    config_path.write_text(json.dumps(config))
    environment = dict(os.environ, XRAY_LOCATION_ASSET=str(args.xray.parent))
    command = [str(args.xray), "run", "-config", str(config_path)]
    checked = subprocess.run(command + ["-test"], capture_output=True, text=True, env=environment, timeout=10)
    if checked.returncode:
        raise AssertionError("Xray rejected generated fixture:\n" + checked.stdout + checked.stderr)
    with log_path.open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=environment)
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise AssertionError("Xray exited before becoming ready")
                try:
                    with socket.create_connection((INGRESS, proxy_port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.025)
            else:
                raise AssertionError("Xray listener did not become ready")
            yield proxy_port
        except BaseException:
            log.flush()
            print(log_path.read_text()[-4000:], file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)


def echo_once(listener, receipts):
    try:
        if listener.type == socket.SOCK_STREAM:
            with contextlib.closing(listener.accept()[0]) as connection:
                connection.settimeout(3)
                body = read_exact(connection, len(PAYLOAD))
                receipts.append((body, connection.getpeername()[0]))
                connection.sendall(body)
        else:
            body, peer = listener.recvfrom(1024)
            receipts.append((body, peer[0]))
            listener.sendto(body, peer)
    except Exception as exc:
        receipts.append(exc)


def positive_case(args, module, work, source, label):
    with endpoint(socket.SOCK_STREAM) as tcp, endpoint(socket.SOCK_DGRAM) as udp:
        allowed = [(TARGET, tcp.getsockname()[1]), (TARGET, udp.getsockname()[1])]
        with xray_running(args, module, work, source, allowed) as proxy:
            for name, listener in (("TCP", tcp), ("UDP", udp)):
                receipts = []
                thread = threading.Thread(target=echo_once, args=(listener, receipts), daemon=True)
                thread.start()
                with socket.create_connection((INGRESS, proxy), timeout=3) as client:
                    client.settimeout(3)
                    if name == "TCP":
                        socks_request(client, 1, TARGET, listener.getsockname()[1])
                        client.sendall(PAYLOAD)
                        assert read_exact(client, len(PAYLOAD)) == PAYLOAD, "TCP echo differed"
                    else:
                        relay = socks_request(client, 3, INGRESS, 0)
                        assert relay[0] == INGRESS, "UDP relay must remain on loopback"
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as packet:
                            packet.bind((INGRESS, 0))
                            packet.settimeout(3)
                            header = b"\x00\x00\x00" + address_bytes(TARGET, listener.getsockname()[1])
                            packet.sendto(header + PAYLOAD, relay)
                            response, peer = packet.recvfrom(1024)
                            assert peer == relay and response == header + PAYLOAD, "UDP echo differed"
                thread.join(timeout=4)
                expected = source or INGRESS
                assert receipts == [(PAYLOAD, expected)], f"{label} {name}: observed {receipts!r}, expected source {expected}"
                print(f"PASS {label}: {name} payload and observed source {expected}", flush=True)


def negative_case(args, module, work, source, label, address=TARGET, allow=True):
    with endpoint(socket.SOCK_STREAM, address) as listener:
        port = listener.getsockname()[1]
        with xray_running(args, module, work, source, [(address, port)] if allow else []) as proxy:
            with socket.create_connection((INGRESS, proxy), timeout=3) as client:
                client.settimeout(3)
                try:
                    socks_request(client, 1, address, port)
                    client.sendall(PAYLOAD)
                    response = client.recv(1024)
                    assert not response, f"{label}: unexpected proxy payload"
                except OSError:
                    pass
            listener.settimeout(.2)
            try:
                connection, peer = listener.accept()
            except socket.timeout:
                pass
            else:
                connection.close()
                raise AssertionError(f"{label}: unexpected target connection from {peer}")
            print(f"PASS {label}: target received no connection", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--module", type=Path, help="Optional generated standalone; default is src/installer_core.py")
    args = parser.parse_args()
    args.xray = args.xray.resolve(strict=True)
    module = load_installer(args.module)
    with tempfile.TemporaryDirectory(prefix="sitekit-egress-") as temporary:
        work = Path(temporary)
        positive_case(args, module, work, "127.0.0.2", "different ingress/egress")
        positive_case(args, module, work, INGRESS, "same ingress/egress")
        positive_case(args, module, work, None, "legacy system routing")
        negative_case(args, module, work, "127.0.0.2", "private target still blocked", allow=False)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("192.0.2.254", 0))
            except OSError:
                negative_case(args, module, work, "192.0.2.254", "unassigned source has no fallback")
            else:
                print("SKIP unassigned-source failure: this OS permits binding the test source")
        try:
            with endpoint(socket.SOCK_STREAM, "::1"):
                pass
        except OSError:
            print("SKIP IPv6-family failure: IPv6 loopback is unavailable")
        else:
            negative_case(args, module, work, "127.0.0.2", "IPv6 target has no fallback", address="::1")
    print("PASS egress loopback integration; public provider routing was not tested")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"FAIL egress integration: {error}", file=sys.stderr)
        sys.exit(1)
