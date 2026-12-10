#!/usr/bin/env python3
"""Exercise the actual managed PT client against an unmodified DNSTT server.

All sockets are loopback-only. A relay forwards DNS datagrams unchanged or
drops them to model an unavailable resolver; this is not full DNS recursion.
The TCP echo service stands in for Tor's ORPort.
"""

import argparse
import random
import contextlib
import heapq
import os
from pathlib import Path
import queue
import socket
import socketserver
import struct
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


class DownloadHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            size = int.from_bytes(read_exact(self.request, 4), "big")
            if 0 < size <= 1024 * 1024:
                self.request.sendall(test_payload(size))
        except (OSError, EOFError):
            pass


class WarmDownloadHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while True:
                size = int.from_bytes(read_exact(self.request, 4), "big")
                if not 0 < size <= 1024 * 1024:
                    return
                self.request.sendall(test_payload(size))
        except (OSError, EOFError):
            pass


class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def dns_error_response(query, rcode):
    # The PT emits a single uncompressed TXT question. Preserve its exact
    # ID and question, not its OPT record or tunnel payload as an answer.
    if len(query)<12 or query[4:6]!=b"\x00\x01":
        raise ValueError("unexpected test DNS question count")
    end=12
    while end<len(query):
        n=query[end]
        end+=1
        if n==0:
            break
        if n>63 or end+n>len(query):
            raise ValueError("invalid test DNS label")
        end+=n
    if end+4>len(query):
        raise ValueError("short test DNS question")
    flags=(int.from_bytes(query[2:4],"big") & 0x0100) | 0x8080 | rcode
    return query[:2]+struct.pack("!5H",flags,1,0,0,0)+query[12:end+4]


class Relay:
    def __init__(self, server, dead=False, rate=0, burst=16, delay=0,
                 rate_after=None, change_after=0, drop_every=0, reply_delay=None,
                 error_every=0, limit_rcode=0, tail_every=0, tail_delay=0):
        self.server = server
        self.dead = dead
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.02)
        self.address = self.sock.getsockname()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.queries = 0
        self.replies = 0
        self.error = None
        self.rate = rate
        self.burst = burst
        self.tokens = float(burst)
        self.refill = time.monotonic()
        self.delay = delay
        self.reply_delay = delay if reply_delay is None else reply_delay
        self.rate_drops = 0
        self.rate_rejections = 0
        self.change_elapsed = None
        self.pre_change_queries = 0
        self.pre_change_rejections = 0
        self.random_drops = 0
        self.drop_every = drop_every
        self.rate_after = rate_after
        self.change_after = change_after
        self.first_query = None
        self.scheduled = []
        self.sequence = 0
        self.error_every = error_every
        self.limit_rcode = limit_rcode
        self.tail_every = tail_every
        self.tail_delay = tail_delay
        self.synthetic_errors = 0
        self.delayed_replies = 0
        self.rate_rejected = False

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

    def allow_query(self, now):
        self.rate_rejected = False
        if self.first_query is None:
            self.first_query = now
        if self.rate_after is not None and now - self.first_query >= self.change_after:
            self.change_elapsed = now - self.first_query
            self.pre_change_queries = self.queries - 1
            self.pre_change_rejections = self.rate_rejections
            self.rate = self.rate_after
            self.rate_after = None
        if self.drop_every and self.queries % self.drop_every == 0:
            self.random_drops += 1
            return False
        if not self.rate:
            return True
        self.tokens = min(self.burst, self.tokens + (now - self.refill) * self.rate)
        self.refill = now
        if self.tokens < 1:
            self.rate_rejected = True
            self.rate_rejections += 1
            if not self.limit_rcode:
                self.rate_drops += 1
            return False
        self.tokens -= 1
        return True

    def forward(self, data, addr, delay):
        if not delay:
            self.sock.sendto(data, addr)
            return
        self.sequence += 1
        heapq.heappush(self.scheduled, (time.monotonic() + delay, self.sequence, data, addr))

    def run(self):
        peer = None
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                while self.scheduled and self.scheduled[0][0] <= now:
                    _, _, data, addr = heapq.heappop(self.scheduled)
                    self.sock.sendto(data, addr)
                timeout = max(0.0001, min(0.02, self.scheduled[0][0] - now)) if self.scheduled else 0.02
                self.sock.settimeout(timeout)
                try:
                    data, addr = self.sock.recvfrom(65535)
                except socket.timeout:
                    continue
                if addr == self.server:
                    self.replies += 1
                    if peer is not None and not self.dead:
                        delay = self.reply_delay
                        if self.tail_every and self.replies % self.tail_every == 0:
                            delay += self.tail_delay
                            self.delayed_replies += 1
                        self.forward(data, peer, delay)
                else:
                    self.queries += 1
                    peer = addr
                    if self.dead:
                        continue
                    allowed=self.allow_query(time.monotonic())
                    rcode=0
                    if self.rate_rejected and self.limit_rcode:
                        rcode=self.limit_rcode
                    elif allowed and self.error_every and self.queries % self.error_every==0:
                        rcode=2
                    if rcode:
                        self.synthetic_errors += 1
                        self.forward(dns_error_response(data,rcode),peer,self.delay+self.reply_delay)
                    elif allowed:
                        self.forward(data,self.server,self.delay)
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


def test_payload(size):
    return bytes((i * 31 + i // 251) % 256 for i in range(size))


def run_case(socks_address, pubkey, server_address, label, options, dead_first, relay_a=None, relay_b=None, size=16*1024, single=False, download=False):
    with Relay(server_address, dead_first, **(relay_a or {})) as a, Relay(server_address, **(relay_b or {})) as b:
        single = single or label == "legacy"
        addresses = [a.address] if single else [a.address, b.address]
        args = f"domain=t.example.com;pubkey={pubkey};udp=" + ",".join(map(endpoint, addresses))
        if options:
            args += ";" + options
        payload = test_payload(size)
        start = time.monotonic()
        with open_socks(socks_address, args) as sock:
            handshake = time.monotonic() - start
            sock.sendall(size.to_bytes(4, 'big') if download else payload)
            echo = read_exact(sock, len(payload))
            if echo != payload:
                raise AssertionError(f"{label}: corrupted echo")
        if not a.queries:
            raise AssertionError(f"{label}: first relay not exercised")
        if not single and not b.queries:
            raise AssertionError(f"{label}: second relay not exercised")
        if dead_first and a.replies:
            raise AssertionError("dead relay unexpectedly carried replies")
        print(
            f"{label}: echo OK, handshake={handshake:.3f}s "
            f"total={time.monotonic() - start:.3f}s "
            f"relay_queries={a.queries},{b.queries} "
            f"relay_replies={a.replies},{b.replies} "
            f"rate_drops={a.rate_drops},{b.rate_drops} "
            f"other_drops={a.random_drops},{b.random_drops} bytes={size+4 if download else 2*size} "
            f"synthetic_errors={a.synthetic_errors},{b.synthetic_errors} delayed_replies={a.delayed_replies},{b.delayed_replies} "
            f"rate_rejections={a.rate_rejections},{b.rate_rejections} "
            f"change_elapsed={a.change_elapsed} pre_change_queries={a.pre_change_queries} "
            f"pre_change_rejections={a.pre_change_rejections}", flush=True,
        )


def run_resolver_experiments(socks_address, pubkey, server_address):
    # Both scenarios use real baseline DNSTT, including its DNS reply hold.
    # A token bucket drops excess queries, rather than delaying every packet.
    scenarios = [
        ("asymmetric", {"rate": 25, "burst": 8, "delay": 0.04}, {"rate": 160, "burst": 24, "delay": 0.01}),
        ("both-limited", {"rate": 65, "burst": 12, "delay": 0.015}, {"rate": 65, "burst": 12, "delay": 0.025}),
    ]
    failed = []
    for trial in range(2):
        for scenario, a, b in scenarios:
            policies = ["round-robin", "adaptive", "paced"] if trial == 0 else ["paced", "adaptive", "round-robin"]
            for policy in policies:
                label = f"{scenario}/{policy}/trial-{trial+1}"
                options = f"udp-policy={policy};poll=warm;udp-stats=1"
                if policy == "paced":
                    options = f"udp-policy=adaptive;poll=warm;udp-stats=1;udp-qps={a['rate']},{b['rate']}"
                try:
                    run_case(socks_address, pubkey, server_address, label,
                             options, False, a, b, size=8*1024)
                except (OSError, EOFError, AssertionError, RuntimeError) as err:
                    print(f"{label}: FAILED {type(err).__name__}: {err}", flush=True)
                    failed.append(label)
    if failed:
        raise RuntimeError(f"resolver experiments failed: {failed}")


def run_auto_pacing_experiments(socks_address, pubkey, server_address, scenario):
    scenarios = {
        "asymmetric": ({"rate": 25, "burst": 8, "delay": 0.04},
                       {"rate": 100, "burst": 12, "delay": 0.01}),
        "rate-change": ({"rate": 80, "burst": 12, "delay": 0.015, "rate_after": 20, "change_after": 5},
                        {"rate": 35, "burst": 8, "delay": 0.025, "rate_after": 90, "change_after": 5}),
        "isolated-loss": ({"rate": 75, "burst": 12, "delay": 0.015, "drop_every": 17},
                          {"rate": 75, "burst": 12, "delay": 0.025, "drop_every": 23}),
    }
    a, b = scenarios[scenario]
    failures = []
    for trial in range(2):
        policies = ["adaptive", "fixed32", "auto", "auto-delivery", "auto-model", "auto-startup", "auto-recovery", "auto-continuous", "auto-probe"] if trial == 0 else ["auto-probe", "auto-continuous", "auto-recovery", "auto-startup", "auto-model", "auto-delivery", "auto", "fixed32", "adaptive"]
        for policy in policies:
            label = f"{scenario}/{policy}/trial-{trial+1}"
            options = "udp-policy=adaptive;poll=warm;udp-stats=1"
            if policy == "fixed32":
                options += ";udp-qps=32"
            elif policy in ("auto", "auto-delivery", "auto-model", "auto-startup", "auto-recovery", "auto-continuous", "auto-probe"):
                options += f";udp-qps={policy}"
            try:
                run_case(socks_address, pubkey, server_address, label, options,
                         False, a, b, size=64*1024)
            except (OSError, EOFError, AssertionError, RuntimeError) as err:
                print(f"{label}: FAILED {type(err).__name__}: {err}", flush=True)
                failures.append(label)
    if failures:
        raise RuntimeError(f"auto pacing experiments failed: {failures}")


def run_joint_window_experiments(socks_address, pubkey, server_address, scenario):
    scenarios = {
        "joint-echo128": (128, 0.04, False, 32*1024),
        "joint-echo32": (32, 0.04, False, 16*1024),
        "joint-rtt600": (128, 0.30, False, 16*1024),
        "joint-download": (256, 0.04, True, 256*1024),
    }
    rate, delay, download, size = scenarios[scenario]
    relay = {"rate": rate, "burst": 8, "delay": delay}
    for trial in range(3):
        candidates = [(profile, window) for profile in ("auto-model", "auto-probe")
                      for window in (64, 16, "auto", "auto-delay")]
        random.Random(20261215+trial).shuffle(candidates)
        for profile, window in candidates:
            label = f"{scenario}/{profile}-window-{window}/trial-{trial+1}"
            options = (f"udp-policy=adaptive;poll=warm;udp-qps={profile};"
                       f"udp-kcp-window={window};udp-stats-interval=1s")
            run_case(socks_address, pubkey, server_address, label, options,
                     False, relay, size=size, single=True, download=download)


def run_window_experiments(socks_address, pubkey, server_address, scenario):
    if scenario.startswith("joint-"):
        return run_joint_window_experiments(socks_address, pubkey, server_address, scenario)
    scenarios = {
        "echo32": (32, 0.04, 0.04, 0, False),
        "echo128": (128, 0.04, 0.04, 0, False),
        "download32": (32, 0.04, 0.04, 0, True),
        "rtt200": (128, 0.10, 0.10, 0, False),
        "rtt600": (128, 0.30, 0.30, 0, False),
        "rtt1000": (64, 0.50, 0.50, 0, False),
        "asymmetric-loss": (64, 0.04, 0.26, 19, False),
        "download600": (128, 0.30, 0.30, 0, True),
    }
    if scenario == "auto-capacity-change":
        # Change the resolver's capacity independently of both client
        # controllers while a sustained transfer is in progress.
        rate, download = "auto-delivery", False
        relay = {"rate": 128, "burst": 8, "delay": 0.075,
                 "rate_after": 32, "change_after": 3}
        size = 48*1024
        candidates = [64, 16, "auto"]
    elif scenario == "auto-capacity-recovery":
        rate, download = "auto-delivery", False
        relay = {"rate": 32, "burst": 8, "delay": 0.075,
                 "rate_after": 128, "change_after": 3}
        size = 48*1024
        candidates = [64, 16, "auto"]
    else:
        rate, delay, reply_delay, drop_every, download = scenarios[scenario]
        relay = {"rate": rate, "burst": 8, "delay": delay,
                 "reply_delay": reply_delay, "drop_every": drop_every}
        size = 64*1024 if download else 16*1024
        candidates = [64, 32, 16, 8, "auto"]
    for trial in range(2):
        windows = candidates if trial == 0 else list(reversed(candidates))
        for window in windows:
            label = f"{scenario}/window-{window}/trial-{trial+1}"
            options = (f"udp-policy=adaptive;poll=warm;udp-qps={rate};"
                       f"udp-kcp-window={window};udp-stats-interval=1s")
            run_case(socks_address, pubkey, server_address, label, options,
                     False, relay, size=size,
                     single=True, download=download)


def run_model_experiments(socks_address, pubkey, server_address, scenario):
    scenarios = {
        "download600": ({"rate": 128, "burst": 8, "delay": 0.30}, True, 128*1024),
        "download80": ({"rate": 64, "burst": 8, "delay": 0.04}, True, 128*1024),
        "download-fast": ({"rate": 256, "burst": 8, "delay": 0.04}, True, 256*1024),
        "download-fast-fixed": ({"rate": 256, "burst": 8, "delay": 0.04}, True, 256*1024),
        "download-window-fast": ({"rate": 256, "burst": 8, "delay": 0.04}, True, 256*1024),
        "download-window-slow": ({"rate": 128, "burst": 8, "delay": 0.30}, True, 128*1024),
        "download-limited": ({"rate": 25, "burst": 8, "delay": 0.04}, True, 32*1024),
        "echo-loss": ({"rate": 64, "burst": 8, "delay": 0.04,
                       "reply_delay": 0.26, "drop_every": 19}, False, 32*1024),
    }
    relay, download, size = scenarios[scenario]
    failures = []
    fixed_comparison = scenario == "download-fast-fixed"
    window_comparison = scenario.startswith("download-window-")
    for trial in range(3 if fixed_comparison or window_comparison else 2):
        if window_comparison:
            rates = [128,256] if scenario.endswith("fast") else [64,128]
            profiles = [f"fixed{rate}-window-{window}" for rate in rates
                        for window in ("none","model","16","64")]
            random.Random(20261210 + trial).shuffle(profiles)
        elif fixed_comparison:
            profiles = ["unpaced", "fixed32", "fixed64", "fixed128", "fixed256",
                        "auto-model", "auto-startup", "auto-model-no-stats"]
            random.Random(20261209 + trial).shuffle(profiles)
        else:
            profiles = ["unpaced", "auto-delivery", "auto-model", "auto-startup", "auto-recovery", "auto-continuous", "auto-probe"]
            if trial:
                profiles.reverse()
        for profile in profiles:
            label = f"{scenario}/{profile}/trial-{trial+1}"
            options = "udp-policy=adaptive;poll=warm;udp-stats-interval=1s"
            if fixed_comparison:
                options += ";udp-kcp-window=64"
            if window_comparison:
                rate, window = profile[5:].split("-window-")
                options += f";udp-kcp-window=64;udp-qps={rate}"
                if window != "none":
                    options += f";udp-dns-window={window}"
            elif profile.startswith("fixed"):
                options += f";udp-qps={profile[5:]}"
            elif profile == "auto-model-no-stats":
                options = "udp-policy=adaptive;poll=warm;udp-kcp-window=64;udp-qps=auto-model"
            elif profile != "unpaced":
                options += f";udp-qps={profile}"
            try:
                run_case(socks_address, pubkey, server_address, label, options,
                         False, relay, size=size, single=True, download=download)
            except (OSError, EOFError, AssertionError, RuntimeError) as err:
                print(f"{label}: FAILED {type(err).__name__}: {err}", flush=True)
                failures.append(label)
    if failures:
        raise RuntimeError(f"DNS model experiments failed: {failures}")


def run_warm_experiments(socks_address, pubkey, server_address, scenario):
    rate = 256 if scenario == "warm-fast" else 64
    size = 256*1024 if rate == 256 else 128*1024
    payload = test_payload(size)
    for trial in range(3):
        profiles = ["unpaced", "auto-model", "auto-startup", "auto-recovery", "auto-continuous", "auto-probe", f"fixed{rate}"]
        random.Random(20261211 + trial).shuffle(profiles)
        for profile in profiles:
            label = f"{scenario}/{profile}/trial-{trial+1}"
            with Relay(server_address, rate=rate, burst=8, delay=0.04) as a:
                options = "udp-policy=adaptive;poll=warm;udp-kcp-window=64;udp-stats-interval=1s"
                if profile.startswith("fixed"):
                    options += f";udp-qps={profile[5:]}"
                elif profile != "unpaced":
                    options += f";udp-qps={profile}"
                args = f"domain=t.example.com;pubkey={pubkey};udp={endpoint(a.address)};{options}"
                started = time.monotonic()
                # A single PT SOCKS connection for all three transfers.
                with open_socks(socks_address, args) as sock:
                    handshake = time.monotonic()-started
                    for phase, pause in (("cold",0), ("warm",0), ("after-idle",5)):
                        if pause:
                            time.sleep(pause)
                        before = (a.queries,a.replies,a.rate_drops)
                        start = time.monotonic()
                        sock.sendall(size.to_bytes(4,"big"))
                        if read_exact(sock,size) != payload:
                            raise AssertionError(f"{label}/{phase}: corrupted download")
                        elapsed = time.monotonic()-start
                        delta = tuple(x-y for x,y in zip((a.queries,a.replies,a.rate_drops),before))
                        # Boundary deltas count relay events during a phase;
                        # outstanding requests can cross phase boundaries.
                        print(f"{label}: phase={phase} OK, handshake={handshake:.3f}s "
                              f"transfer={elapsed:.3f}s queries={delta[0]} replies={delta[1]} "
                              f"rate_drops={delta[2]} bytes={size}",flush=True)


def run_ack_experiments(socks_address, pubkey, server_address, scenario):
    scenarios = {
        "fast": (256, 0.04, 0.04, 0, True, 256*1024),
        "limited": (64, 0.04, 0.04, 0, True, 128*1024),
        "high-rtt": (128, 0.30, 0.30, 0, True, 128*1024),
        "echo-loss": (64, 0.04, 0.26, 19, False, 32*1024),
    }
    rate, delay, reply_delay, drop_every, download, size = scenarios[scenario]
    relay = {"rate": rate, "burst": 8, "delay": delay,
             "reply_delay": reply_delay, "drop_every": drop_every}
    for trial in range(3):
        candidates = [(profile, ack) for profile in (f"fixed{rate}", "auto-model", "auto-probe")
                      for ack in (0,1)]
        random.Random(20261212+trial).shuffle(candidates)
        for profile, ack in candidates:
            label = f"ack-{scenario}/{profile}-ack{ack}/trial-{trial+1}"
            pacing = profile[5:] if profile.startswith("fixed") else profile
            options = (f"udp-policy=adaptive;poll=warm;udp-qps={pacing};"
                       f"udp-kcp-window=64;udp-ack-nodelay={ack};udp-stats-interval=1s")
            run_case(socks_address, pubkey, server_address, label, options,
                     False, relay, size=size, single=True, download=download)


def run_field_experiments(socks_address,pubkey,server_address,scenario):
    scenarios={
        "servfail": ({"rate":128,"burst":8,"delay":0.04,"error_every":13},True,256*1024),
        "overload": ({"rate":128,"burst":8,"delay":0.04,"limit_rcode":2},True,256*1024),
        "delay-tail": ({"rate":128,"burst":8,"delay":0.04,"tail_every":9,"tail_delay":0.8},True,256*1024),
        "mixed-echo": ({"rate":96,"burst":8,"delay":0.04,"limit_rcode":5,"error_every":17,
                        "tail_every":11,"tail_delay":0.6},False,32*1024),
    }
    relay,download,size=scenarios[scenario]
    profiles={
        "unpaced": "",
        "model": ";udp-qps=auto-model",
        "model-delay": ";udp-qps=auto-model;udp-kcp-window=auto-delay",
        "probe-delay": ";udp-qps=auto-probe;udp-kcp-window=auto-delay",
        "model-ack-aware": ";udp-qps=auto-model",
        "model-delay-ack-aware": ";udp-qps=auto-model;udp-kcp-window=auto-delay",
    }
    for trial in range(3):
        order=list(profiles)
        random.Random(20261209+trial).shuffle(order)
        for profile in order:
            label=f"field-{scenario}/{profile}/trial-{trial+1}"
            poll="ack-aware" if profile.endswith("-ack-aware") else "warm"
            run_case(socks_address,pubkey,server_address,label,
                     f"udp-policy=adaptive;poll={poll};udp-stats-interval=1s"+profiles[profile],
                     False,relay,size=size,single=True,download=download)


def run_field_interactive(socks_address,pubkey,server_address,scenario):
    relay={"rate":128,"burst":8,"delay":0.04}
    if scenario=="interactive-mixed":
        relay.update(limit_rcode=2,error_every=19,tail_every=13,tail_delay=0.6)
    for trial in range(3):
        candidates=[(window,poll) for window in ("64","auto-delay") for poll in ("warm","ack-aware")]
        random.Random(20261209+trial).shuffle(candidates)
        for window,poll in candidates:
            label=f"{scenario}/window-{window}-{poll}/trial-{trial+1}"
            with Relay(server_address,**relay) as a:
                options=f"udp-policy=adaptive;poll={poll};udp-qps=auto-model;udp-kcp-window={window};udp-stats-interval=1s"
                args=f"domain=t.example.com;pubkey={pubkey};udp={endpoint(a.address)};{options}"
                started=time.monotonic()
                with open_socks(socks_address,args) as sock:
                    handshake=time.monotonic()-started
                    for phase,size,pause in (("short1",1024,0),("short2",1024,5),("short3",1024,10),
                                            ("bulk1",128*1024,0),("bulk2",128*1024,0),("resume",1024,10)):
                        if pause:
                            time.sleep(pause)
                        before=(a.queries,a.synthetic_errors)
                        start=time.monotonic()
                        sock.sendall(size.to_bytes(4,"big"))
                        first=read_exact(sock,1)
                        ttfb=time.monotonic()-start
                        if first+read_exact(sock,size-1)!=test_payload(size):
                            raise AssertionError(f"{label}/{phase}: corrupt payload")
                        elapsed=time.monotonic()-start
                        print(f"{label}: phase={phase} OK, handshake={handshake:.3f}s "
                              f"ttfb={ttfb:.3f}s transfer={elapsed:.3f}s "
                              f"queries={a.queries-before[0]} synthetic_errors={a.synthetic_errors-before[1]} bytes={size}",flush=True)


def run_bounded_window_experiments(socks_address,pubkey,server_address,scenario):
    scenarios={
        "clean": ({"rate":128,"burst":8,"delay":0.04},True,256*1024),
        "tail": ({"rate":128,"burst":8,"delay":0.04,"tail_every":9,"tail_delay":0.8},True,256*1024),
        "overload": ({"rate":128,"burst":8,"delay":0.04,"limit_rcode":2},True,256*1024),
        "high-rtt": ({"rate":128,"burst":8,"delay":0.30},True,128*1024),
        "mixed-echo": ({"rate":96,"burst":8,"delay":0.04,"limit_rcode":5,"error_every":17,
                        "tail_every":11,"tail_delay":0.6},False,32*1024),
    }
    relay,download,size=scenarios[scenario]
    rate=relay["rate"]
    candidates=[(p,w) for p in ("auto-model","auto-probe",str(rate)) for w in ("model","bounded")]
    # Same DNS model window, but no arrival-span gate on growth.
    # This is a comparator, not a pure one-line ablation of auto-model.
    candidates.append(("auto-delivery","model"))
    # Pure ablation: same model/window/loss cut; omit only ordinary growth gate.
    candidates.append(("auto-model-no-growth-gate","model"))
    for trial in range(3):
        order=list(candidates)
        random.Random(20261209+trial).shuffle(order)
        for profile,window in order:
            label=f"bounded-{scenario}/{profile}-{window}/trial-{trial+1}"
            options=(f"udp-policy=adaptive;poll=warm;udp-qps={profile};"
                     f"udp-kcp-window=auto-delay;udp-dns-window={window};udp-stats-interval=1s")
            run_case(socks_address,pubkey,server_address,label,options,False,relay,
                     size=size,single=True,download=download)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--resolver-experiment", action="store_true")
    parser.add_argument("--auto-pacing-scenario", choices=["asymmetric", "rate-change", "isolated-loss"])
    parser.add_argument("--window-scenario", choices=["echo32", "echo128", "download32", "rtt200", "rtt600", "rtt1000", "asymmetric-loss", "download600", "auto-capacity-change", "auto-capacity-recovery", "joint-echo128", "joint-echo32", "joint-rtt600", "joint-download"])
    parser.add_argument("--model-scenario", choices=["download600", "download80", "echo-loss", "download-fast", "download-limited", "download-fast-fixed", "download-window-fast", "download-window-slow", "warm-fast", "warm-limited"])
    parser.add_argument("--ack-scenario", choices=["fast", "limited", "high-rtt", "echo-loss"])
    parser.add_argument('--field-scenario',choices=['servfail','overload','delay-tail','mixed-echo','interactive-clean','interactive-mixed'])
    parser.add_argument('--bounded-scenario',choices=['clean','tail','overload','high-rtt','mixed-echo'])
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
        handler = DownloadHandler if args.window_scenario in ("download32", "download600", "joint-download") or args.model_scenario in ("download600", "download80", "download-fast", "download-limited", "download-fast-fixed", "download-window-fast", "download-window-slow") else EchoHandler
        if args.bounded_scenario and args.bounded_scenario!="mixed-echo":
            handler=DownloadHandler
        if args.field_scenario and args.field_scenario!="mixed-echo":
            handler=WarmDownloadHandler if args.field_scenario.startswith("interactive-") else DownloadHandler
        if args.ack_scenario and args.ack_scenario != "echo-loss":
            handler = DownloadHandler
        if args.model_scenario in ("warm-fast", "warm-limited"):
            handler = WarmDownloadHandler
        with EchoServer(("127.0.0.1", 0), handler) as echo:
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
                        if args.bounded_scenario:
                            run_bounded_window_experiments(socks_address,pubkey,server_address,args.bounded_scenario)
                        elif args.field_scenario and args.field_scenario.startswith('interactive-'):
                            run_field_interactive(socks_address,pubkey,server_address,args.field_scenario)
                        elif args.field_scenario:
                            run_field_experiments(socks_address,pubkey,server_address,args.field_scenario)
                        elif args.ack_scenario:
                            run_ack_experiments(socks_address, pubkey, server_address, args.ack_scenario)
                        elif args.model_scenario in ("warm-fast", "warm-limited"):
                            run_warm_experiments(socks_address, pubkey, server_address, args.model_scenario)
                        elif args.model_scenario:
                            run_model_experiments(socks_address, pubkey, server_address, args.model_scenario)
                        elif args.window_scenario:
                            run_window_experiments(socks_address, pubkey, server_address, args.window_scenario)
                        elif args.auto_pacing_scenario:
                            run_auto_pacing_experiments(socks_address, pubkey, server_address, args.auto_pacing_scenario)
                        elif args.resolver_experiment:
                            run_resolver_experiments(socks_address, pubkey, server_address)
                        else:
                            run_case(socks_address, pubkey, server_address, "legacy", "", False)
                            run_case(socks_address, pubkey, server_address, "round-robin-warm", "poll=warm", False)
                            run_case(socks_address, pubkey, server_address, "adaptive-dead-path", "udp-policy=adaptive;poll=inflight;udp-stats=1", True)
                            run_case(socks_address, pubkey, server_address, "auto-pacing", "udp-policy=adaptive;poll=warm;udp-qps=auto;udp-stats=1", False, size=4*1024)
                            run_case(socks_address, pubkey, server_address, "model-pacing", "udp-policy=adaptive;poll=warm;udp-qps=auto-model;udp-stats=1", False, size=4*1024)
                            run_case(socks_address, pubkey, server_address, "continuous-pacing", "udp-policy=adaptive;poll=warm;udp-qps=auto-continuous;udp-stats=1", False, size=4*1024)
                            run_case(socks_address, pubkey, server_address, "probe-pacing", "udp-policy=adaptive;poll=warm;udp-qps=auto-probe;udp-stats=1", False, size=16*1024)
                            run_case(socks_address, pubkey, server_address, "delay-window-no-stats", "udp-policy=adaptive;poll=warm;udp-qps=auto-probe;udp-kcp-window=auto-delay", False, size=16*1024, single=True)
                            run_case(socks_address, pubkey, server_address, "ack-aware-no-stats", "udp-policy=adaptive;poll=ack-aware;udp-qps=auto-model", False, size=16*1024, single=True)
                            run_case(socks_address, pubkey, server_address, "bounded-window-no-stats", "udp-policy=adaptive;poll=warm;udp-qps=auto-model;udp-dns-window=bounded", False, size=16*1024, single=True)
                    stats = (root / "client-state" / "stderr.log").read_text()
                    # Only print the new aggregate diagnostic lines, not the
                    # PT's other logs (which may contain bridge arguments).
                    summaries = [line for line in stats.splitlines() if " udp-stats " in line]
                    if not summaries or not any("resolver_index=" in line for line in summaries):
                        raise RuntimeError("missing opt-in UDP session diagnostics")
                    if args.window_scenario and not any("sample=1" in line and "kcp_rto_ms=" in line for line in summaries):
                        raise RuntimeError("missing periodic KCP diagnostics")
                    if args.window_scenario and not any("kcp_window_increases=" in line for line in summaries):
                        raise RuntimeError("missing window-controller diagnostics")
                    if args.model_scenario == "download-fast-fixed":
                        for marker in ("shadow_legacy_epoch_zero=", "unique_downlink_push_bytes="):
                            if not any(marker in line for line in summaries):
                                raise RuntimeError(f"missing research diagnostics: {marker}")
                    if args.ack_scenario:
                        timing = [line for line in summaries if " udp-stats ack_timing_samples=" in line]
                        if len(timing) != 18 or any("ack_timing_samples=0 " in line for line in timing):
                            raise RuntimeError(f"missing ACK timing summaries: {len(timing)}")
                    if args.window_scenario and args.window_scenario.startswith("joint-"):
                        timing = [line for line in summaries if " udp-stats queue_timing_samples=" in line]
                        if len(timing) != 24 or any("queue_timing_samples=0 " in line or "queue_timing_unmatched=0 " not in line or "queue_timing_overflow=0 " not in line for line in timing):
                            raise RuntimeError(f"incomplete joint queue timing summaries: {len(timing)}")
                        age = [line for line in summaries if " udp-stats queue_age_valid=" in line]
                        if len(age) != 6 or any("queue_age_valid=false" in line for line in summaries):
                            raise RuntimeError(f"invalid age tracking: {len(age)} final summaries")
                    if args.field_scenario:
                        outcomes=[line for line in summaries if " udp-stats dns_outcome_resolver_index=" in line]
                        expected=12 if args.field_scenario.startswith("interactive-") else 18
                        if len(outcomes)!=expected:
                            raise RuntimeError(f"expected {expected} outcome summaries, got {len(outcomes)}")
                        if args.field_scenario in ("servfail","overload","mixed-echo","interactive-mixed") and not any(
                            int(token.split("=")[1])>0 for line in outcomes for token in line.split()
                            if token.startswith(("dns_servfail=","dns_refused="))
                        ):
                            raise RuntimeError("no synthetic DNS errors matched")
                    if args.bounded_scenario:
                        windows=[line for line in summaries if " udp-stats dns_bounded_resolver_index=" in line]
                        outcomes=[line for line in summaries if " udp-stats dns_outcome_resolver_index=" in line]
                        if len(windows)!=9 or len(outcomes)!=24:
                            raise RuntimeError(f"incomplete window telemetry: {len(windows)}/{len(outcomes)}")
                    for line in summaries:
                        print(line, flush=True)
            finally:
                echo.shutdown()
                worker.join(2)


if __name__ == "__main__":
    main()
