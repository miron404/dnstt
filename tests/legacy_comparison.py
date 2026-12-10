#!/usr/bin/env python3
"""Compare original and fork defaults with experimental UDP profiles.
Loopback only; identical original server and relay per randomized block.
All clients run without optional diagnostics to avoid asymmetric overhead.
"""
import argparse
import contextlib
from pathlib import Path
import random
import socket
import subprocess
import tempfile
import threading

from pt_interop import DownloadHandler, EchoHandler, EchoServer, endpoint, managed_pt, run_case


SCENARIOS = {
    "clean": ({"rate": 128, "burst": 8, "delay": 0.04}, True, 256*1024),
    "tail": ({"rate": 128, "burst": 8, "delay": 0.04, "tail_every": 9, "tail_delay": 0.8}, True, 256*1024),
    "overload": ({"rate": 128, "burst": 8, "delay": 0.04, "limit_rcode": 2}, True, 256*1024),
    "high-rtt": ({"rate": 128, "burst": 8, "delay": 0.30}, True, 128*1024),
    "mixed-echo": ({"rate": 96, "burst": 8, "delay": 0.04, "limit_rcode": 5,
                    "error_every": 17, "tail_every": 11, "tail_delay": 0.6}, False, 32*1024),
    # Sustained demand after capacity falls. Explicit SERVFAIL is counted
    # as a synthetic error, not a rate drop, by the shared relay.
    "capacity-drop": ({"rate": 128, "rate_after": 32, "change_after": 3,
                       "burst": 8, "delay": 0.04, "limit_rcode": 2,
                       "tail_every": 9, "tail_delay": 0.8}, True, 512*1024),
    "low32-tail": ({"rate": 32, "burst": 8, "delay": 0.04, "limit_rcode": 2,
                    "tail_every": 9, "tail_delay": 0.8}, True, 256*1024),
    "late-drop": ({"rate": 128, "rate_after": 32, "change_after": 8,
                   "burst": 8, "delay": 0.04, "limit_rcode": 2}, True, 1024*1024),
    "capacity-rise": ({"rate": 32, "rate_after": 128, "change_after": 5,
                       "burst": 8, "delay": 0.04, "limit_rcode": 2,
                       "tail_every": 9, "tail_delay": 0.8}, True, 512*1024),
}


def profiles(scenario, rate, focused=False):
    out = [
        ("original-legacy", "original", ""),
        ("fork-legacy", "fork", ""),
        ("unpaced", "fork", "udp-policy=adaptive;poll=warm"),
    ]
    def add(profile, window):
        out.append((profile + "-" + window, "fork",
                    f"udp-policy=adaptive;poll=warm;udp-qps={profile};"
                    f"udp-kcp-window=auto-delay;udp-dns-window={window}"))
    if focused:
        # Keep identical original/default controls and isolate the candidate
        # against previous controllers, including the existing fast startup.
        out.pop()  # unpaced is covered by the original broad comparison
        for profile in ("auto-model", "auto-model-robust", "auto-model-no-growth-gate",
                        "auto-startup", "auto-probe", "auto-delivery"):
            add(profile, "model")
        return out
    for profile in ("auto-model", "auto-probe", "auto-delivery", "auto-model-no-growth-gate"):
        add(profile, "model")
    if scenario != "capacity-drop":
        for profile in ("auto-model", "auto-probe", str(rate)):
            add(profile, "bounded")
        add(str(rate), "model")
    return out


def client_address(stack, binary, state):
    advertised = stack.enter_context(managed_pt(
        [str(binary), "-utls", "none"], state,
        {"TOR_PT_CLIENT_TRANSPORTS": "dnstt"}, "CMETHOD", "CMETHODS DONE"))
    if advertised[1:3] != ["dnstt", "socks5"]:
        raise RuntimeError(f"unexpected client method: {advertised}")
    host, port = advertised[3].rsplit(":", 1)
    return host, int(port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--original-client", required=True, type=Path)
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--scenario", required=True, choices=SCENARIOS)
    parser.add_argument("--focused", action="store_true")
    args = parser.parse_args()
    relay, download, size = SCENARIOS[args.scenario]
    candidates = profiles(args.scenario, relay["rate"], args.focused)
    failures = []
    completed = 0
    with tempfile.TemporaryDirectory(prefix="dnstt-legacy-") as directory:
        root = Path(directory)
        private, public = root / "server.key", root / "server.pub"
        server = str(args.server.resolve())
        subprocess.run([server, "-gen-key", "-privkey-file", str(private),
                        "-pubkey-file", str(public)], check=True, timeout=10)
        pubkey = public.read_text().strip()
        with EchoServer(("127.0.0.1", 0), DownloadHandler if download else EchoHandler) as echo:
            worker = threading.Thread(target=echo.serve_forever, daemon=True)
            worker.start()
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind(("127.0.0.1", 0))
                    server_address = probe.getsockname()
                with contextlib.ExitStack() as stack:
                    stack.enter_context(managed_pt(
                        [server, "-privkey-file", str(private), "t.example.com"],
                        root / "server-state",
                        {"TOR_PT_SERVER_TRANSPORTS": "dnstt",
                         "TOR_PT_SERVER_BINDADDR": "dnstt-" + endpoint(server_address),
                         "TOR_PT_ORPORT": endpoint(echo.server_address)},
                        "SMETHOD", "SMETHODS DONE"))
                    addresses = {
                        "fork": client_address(stack, args.client.resolve(), root / "fork-state"),
                        "original": client_address(stack, args.original_client.resolve(), root / "original-state"),
                    }
                    for trial in range(3):
                        order = list(candidates)
                        random.Random(20261210 + trial).shuffle(order)
                        for profile, client, options in order:
                            label = f"legacy-{args.scenario}/{profile}/trial-{trial+1}"
                            try:
                                run_case(addresses[client], pubkey, server_address,
                                         label, options, False, relay,
                                         size=size, single=True, download=download)
                                completed += 1
                            except (OSError, EOFError, AssertionError, RuntimeError) as err:
                                print(f"{label}: FAILED {type(err).__name__}: {err}", flush=True)
                                failures.append(label)
            finally:
                echo.shutdown()
                worker.join(2)
    print(f"comparison completed={completed} failed={len(failures)} expected={3*len(candidates)}", flush=True)
    if failures:
        raise RuntimeError(f"comparison failures: {failures}")


if __name__ == "__main__":
    main()
