#!/usr/bin/env python3
"""Exercise the actual managed PT client against an unmodified DNSTT server.

All sockets are loopback-only. A relay forwards DNS datagrams unchanged or
drops them to model an unavailable resolver; this is not full DNS recursion.
The TCP echo service stands in for Tor's ORPort.
"""

import argparse
import contextlib
import os
from pathlib import Path
import queue
import socket
import socketserver
import subprocess
import tempfile
import threading
import time


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(65536):
                self.request.sendall(data)
        except OSError:
            pass


class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


class Relay:
    def __init__(self, server, dead=False):
        self.server = server
        self.dead = dead
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.address = self.sock.getsockname()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.queries = 0
        self.replies = 0
        self.error = None

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()
        if self.thread.is_alive():
            raise RuntimeError("relay thread did not exit")
        if self.error is not None and exc[0] is None:
            raise self.error

    def run(self):
        peer = None
        try:
            while not self.stop.is_set():
                try:
                    data, addr = self.sock.recvfrom(65535)
                except socket.timeout:
                    continue
                if addr == self.server:
                    self.replies += 1
                    if peer is not None and not self.dead:
                        self.sock.sendto(data, peer)
                else:
                    self.queries += 1
                    peer = addr
                    if not self.dead:
                        self.sock.sendto(data, self.server)
        except OSError as err:
            self.error = err


def endpoint(addr):
    return f"{addr[0]}:{addr[1]}"


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError(f"short SOCKS or stream read: {len(data)}/{count}")
        data.extend(chunk)
    return bytes(data)


def open_socks(address, bridge_args):
    sock = socket.create_connection(address, timeout=30)
    sock.settimeout(30)
    try:
        sock.sendall(bytes([5, 1, 2]))
        if read_exact(sock, 2) != bytes([5, 2]):
            raise RuntimeError("SOCKS server did not select PT argument authentication")
        username = bridge_args.encode("ascii")
        if not 1 <= len(username) <= 255:
            raise ValueError("test bridge arguments exceed SOCKS username size")
        # goptlib concatenates username and password as PT arguments. A single
        # NUL password is ignored, matching the Tor PT convention.
        sock.sendall(bytes([1, len(username)]) + username + bytes([1, 0]))
        if read_exact(sock, 2) != bytes([1, 0]):
            raise RuntimeError("SOCKS PT argument authentication failed")
        # The DNSTT PT uses the bridge arguments, not this placeholder target.
        sock.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1, 0, 1]))
        header = read_exact(sock, 4)
        if header[:3] != bytes([5, 0, 0]):
            raise RuntimeError(f"SOCKS CONNECT failed: {header.hex()}")
        if header[3] == 1:
            read_exact(sock, 4 + 2)
        elif header[3] == 4:
            read_exact(sock, 16 + 2)
        elif header[3] == 3:
            read_exact(sock, read_exact(sock, 1)[0] + 2)
        else:
            raise RuntimeError(f"invalid SOCKS address type: {header[3]}")
        return sock
    except BaseException:
        sock.close()
        raise


@contextlib.contextmanager
def managed_pt(command, state, env_extra, method, done):
    state.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("TOR_PT_")}
    env.update({
        "TOR_PT_MANAGED_TRANSPORT_VER": "1",
        "TOR_PT_STATE_LOCATION": str(state),
        "TOR_PT_EXIT_ON_STDIN_CLOSE": "1",
        **env_extra,
    })
    log_path = state / "stderr.log"
    with log_path.open("w") as log:
        proc = subprocess.Popen(
            command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=log, text=True, bufsize=1,
        )
        lines = queue.Queue()

        def collect():
            for line in proc.stdout:
                lines.put(line.rstrip())
            lines.put(None)

        reader = threading.Thread(target=collect, daemon=True)
        reader.start()
        try:
            deadline = time.monotonic() + 15
            advertised = None
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("PT startup timed out")
                line = lines.get(timeout=left)
                if line is None:
                    raise RuntimeError(f"PT exited during startup: {proc.poll()}")
                print(f"{state.name}: {line}", flush=True)
                if line.startswith(method + " "):
                    advertised = line.split()
                if line == done:
                    break
            if advertised is None:
                raise RuntimeError(f"PT did not advertise {method}")
            yield advertised
        except BaseException:
            log.flush()
            print(log_path.read_text()[-16000:], flush=True)
            raise
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
            reader.join(2)
            proc.stdout.close()


def run_case(socks_address, pubkey, server_address, label, options, dead_first):
    with Relay(server_address, dead_first) as a, Relay(server_address) as b:
        addresses = [a.address] if label == "legacy" else [a.address, b.address]
        args = f"domain=t.example.com;pubkey={pubkey};udp=" + ",".join(map(endpoint, addresses))
        if options:
            args += ";" + options
        payload = bytes((i * 31 + i // 251) % 256 for i in range(16 * 1024))
        start = time.monotonic()
        with open_socks(socks_address, args) as sock:
            handshake = time.monotonic() - start
            sock.sendall(payload)
            echo = read_exact(sock, len(payload))
            if echo != payload:
                raise AssertionError(f"{label}: corrupted echo")
        if not a.queries:
            raise AssertionError(f"{label}: first relay not exercised")
        if label != "legacy" and not b.queries:
            raise AssertionError(f"{label}: second relay not exercised")
        if dead_first and a.replies:
            raise AssertionError("dead relay unexpectedly carried replies")
        print(
            f"{label}: echo OK, handshake={handshake:.3f}s "
            f"total={time.monotonic() - start:.3f}s "
            f"relay_queries={a.queries},{b.queries} "
            f"relay_replies={a.replies},{b.replies}", flush=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--server", required=True, type=Path)
    args = parser.parse_args()
    client = str(args.client.resolve())
    server = str(args.server.resolve())

    with tempfile.TemporaryDirectory(prefix="dnstt-pt-") as directory:
        root = Path(directory)
        private, public = root / "server.key", root / "server.pub"
        subprocess.run(
            [server, "-gen-key", "-privkey-file", str(private), "-pubkey-file", str(public)],
            check=True, timeout=10,
        )
        pubkey = public.read_text().strip()
        with EchoServer(("127.0.0.1", 0), EchoHandler) as echo:
            worker = threading.Thread(target=echo.serve_forever, daemon=True)
            worker.start()
            try:
                # Reserve a candidate local UDP port for the baseline PT. The
                # baseline rejects port 0, so release it before PT startup.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind(("127.0.0.1", 0))
                    server_address = probe.getsockname()
                with managed_pt(
                    [server, "-privkey-file", str(private), "t.example.com"],
                    root / "server-state",
                    {
                        "TOR_PT_SERVER_TRANSPORTS": "dnstt",
                        "TOR_PT_SERVER_BINDADDR": "dnstt-" + endpoint(server_address),
                        "TOR_PT_ORPORT": endpoint(echo.server_address),
                    },
                    "SMETHOD", "SMETHODS DONE",
                ):
                    with managed_pt(
                        [client, "-utls", "none"], root / "client-state",
                        {"TOR_PT_CLIENT_TRANSPORTS": "dnstt"},
                        "CMETHOD", "CMETHODS DONE",
                    ) as advertised:
                        if advertised[1:3] != ["dnstt", "socks5"]:
                            raise RuntimeError(f"unexpected client method: {advertised}")
                        host, port = advertised[3].rsplit(":", 1)
                        socks_address = (host, int(port))
                        run_case(socks_address, pubkey, server_address, "legacy", "", False)
                        run_case(socks_address, pubkey, server_address, "round-robin-warm", "poll=warm", False)
                        run_case(socks_address, pubkey, server_address, "adaptive-dead-path", "udp-policy=adaptive;poll=inflight", True)
            finally:
                echo.shutdown()
                worker.join(2)


if __name__ == "__main__":
    main()
