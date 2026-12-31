#!/usr/bin/env python3
"""Linux network-namespace iperf3 + pprof benchmark for masq.

Runs two masq instances in isolated network namespaces connected by a private
veth pair, measures iperf3 throughput over the CONNECT-IP TUN interfaces, and
optionally captures Go pprof CPU & heap profiles from both nodes.

Usage (root or inside `unshare --user --map-root-user --mount --net`):
  python3 scripts/bench.py --bin ./masq --output ./bench-out
  python3 scripts/bench.py --bin ./masq --output ./bench-out --duration 15 --streams 4 --directions outbound,inbound,bidir --pprof
  python3 scripts/bench.py --bin ./masq --output ./bench-out --affinity 0 --peer-affinity 1 --load-affinity 2,3
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def run(cmd: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def ns_cmd(ns: str, cmd: list[str], affinity: str | None = None) -> list[str]:
    prefix = ["ip", "netns", "exec", ns]
    if affinity:
        prefix += ["taskset", "-c", affinity]
    return prefix + cmd


def parse_cpu_list(spec: str) -> set[int]:
    cpus: set[int] = set()
    for part in spec.split(","):
        bounds = part.split("-")
        if len(bounds) > 2 or not all(b.isdigit() for b in bounds):
            raise ValueError(f"invalid cpu list: {spec!r}")
        if len(bounds) == 1:
            cpus.add(int(bounds[0]))
        else:
            cpus.update(range(int(bounds[0]), int(bounds[1]) + 1))
    return cpus


def wait_for_link(ns: str, ifname: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = run(["ip", "netns", "exec", ns, "ip", "link", "show", ifname], check=False, capture=True)
        if r.returncode == 0:
            return
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for interface {ifname} in netns {ns}")


def fetch_pprof(ns: str, url: str, dest: Path) -> None:
    # Fetch pprof inside the namespace via curl/python so localhost:port resolves cleanly.
    r = run(
        [
            "ip", "netns", "exec", ns,
            sys.executable, "-c",
            f"import urllib.request, pathlib; pathlib.Path({str(dest)!r}).write_bytes(urllib.request.urlopen({url!r}, timeout=60).read())",
        ],
        check=False,
        capture=True,
    )
    if r.returncode != 0:
        print(f"[warn] pprof fetch failed ({url}): {r.stderr.strip()}", file=sys.stderr)


def parse_iperf_summary(data: dict) -> dict:
    end = data.get("end", {})
    if "sum_sent" in end:
        sent = end["sum_sent"]
        recv = end.get("sum_received", {})
        res = {
            "sender_mbps": round(sent.get("bits_per_second", 0) / 1e6, 2),
            "receiver_mbps": round(recv.get("bits_per_second", 0) / 1e6, 2),
            "retransmits": sent.get("retransmits", 0),
        }
        if "sum_sent_bidir_reverse" in end:
            rsent = end["sum_sent_bidir_reverse"]
            rrecv = end.get("sum_received_bidir_reverse", {})
            res["reverse_sender_mbps"] = round(rsent.get("bits_per_second", 0) / 1e6, 2)
            res["reverse_receiver_mbps"] = round(rrecv.get("bits_per_second", 0) / 1e6, 2)
            res["reverse_retransmits"] = rsent.get("retransmits", 0)
            res["total_receiver_mbps"] = round(res["receiver_mbps"] + res["reverse_receiver_mbps"], 2)
        return res
    if "sum" in end:
        s = end["sum"]
        res = {
            "mbps": round(s.get("bits_per_second", 0) / 1e6, 2),
            "lost_percent": round(s.get("lost_percent", 0), 3),
        }
        if "sum_bidir_reverse" in end:
            rs = end["sum_bidir_reverse"]
            res["reverse_mbps"] = round(rs.get("bits_per_second", 0) / 1e6, 2)
            res["reverse_lost_percent"] = round(rs.get("lost_percent", 0), 3)
            res["total_mbps"] = round(res["mbps"] + res["reverse_mbps"], 2)
        return res
    return {}


def main() -> None:
    ap = argparse.ArgumentParser(description="Linux netns iperf3 + pprof benchmark for masq")
    ap.add_argument("--bin", required=True, type=Path, help="Path to compiled Linux masq binary")
    ap.add_argument("--output", required=True, type=Path, help="Directory to store results, logs, and profiles")
    ap.add_argument("--duration", type=int, default=10, help="iperf3 duration in seconds per direction")
    ap.add_argument("--streams", type=int, default=1, help="Number of parallel iperf3 streams")
    ap.add_argument("--protocol", choices=["tcp", "udp"], default="tcp")
    ap.add_argument("--rate", default="0", help="UDP target bitrate (iperf3 -b, e.g. 2G or 0 for unlimited)")
    ap.add_argument("--directions", default="outbound,inbound,bidir", help="Comma-separated: outbound,inbound,bidir")
    ap.add_argument("--mtu", type=int, default=1400, help="Tunnel MTU")
    ap.add_argument("--delay", default=None, help="Optional tc netem one-way delay (e.g. 20ms)")
    ap.add_argument("--gro", choices=["on", "off"], default=None, help="Optional veth GRO toggle via ethtool")
    ap.add_argument("--affinity", default=None, help="CPU list for node A (taskset -c)")
    ap.add_argument("--peer-affinity", default=None, help="CPU list for node B (taskset -c)")
    ap.add_argument("--load-affinity", default=None, help="CPU list for iperf3 client/server (taskset -c)")
    ap.add_argument("--gomaxprocs", type=int, default=None, help="Optional GOMAXPROCS for each masq process")
    ap.add_argument("--pprof", action="store_true", help="Capture CPU and heap pprof profiles during the first direction")
    args = ap.parse_args()

    masq_bin = args.bin.resolve()
    if not masq_bin.is_file():
        sys.exit(f"masq binary not found: {masq_bin}")
    required_tools = ["ip", "iperf3"]
    if args.gro:
        required_tools.append("ethtool")
    if args.delay:
        required_tools.append("tc")
    for tool in required_tools:
        if shutil.which(tool) is None:
            sys.exit(f"required tool not found in PATH: {tool}")

    # Validate non-overlapping CPU pins if multiple are specified.
    pinned = {}
    for label, spec in (("affinity", args.affinity), ("peer-affinity", args.peer_affinity), ("load-affinity", args.load_affinity)):
        if spec:
            pinned[label] = parse_cpu_list(spec)
    names = list(pinned)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            overlap = pinned[names[i]] & pinned[names[j]]
            if overlap:
                sys.exit(f"--{names[i]} and --{names[j]} share CPUs: {sorted(overlap)}")

    directions = [d.strip() for d in args.directions.split(",") if d.strip()]
    for d in directions:
        if d not in {"outbound", "inbound", "bidir"}:
            sys.exit(f"invalid direction: {d}")

    out_dir = args.output.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    pid = os.getpid()
    ns_a = f"masq-a-{pid}"
    ns_b = f"masq-b-{pid}"
    veth_a = f"veth-a-{pid % 10000}"
    veth_b = f"veth-b-{pid % 10000}"

    procs: list[subprocess.Popen] = []
    tmp = Path(tempfile.mkdtemp(prefix="masq-bench-"))
    try:
        # 1. Create namespaces and veth pair.
        run(["ip", "netns", "add", ns_a])
        run(["ip", "netns", "add", ns_b])
        run(["ip", "link", "add", veth_a, "type", "veth", "peer", "name", veth_b])
        run(["ip", "link", "set", veth_a, "netns", ns_a])
        run(["ip", "link", "set", veth_b, "netns", ns_b])

        for ns, dev, addr in ((ns_a, veth_a, "10.200.0.1/30"), (ns_b, veth_b, "10.200.0.2/30")):
            run(["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"])
            run(["ip", "netns", "exec", ns, "ip", "addr", "add", addr, "dev", dev])
            run(["ip", "netns", "exec", ns, "ip", "link", "set", dev, "up"])
            if args.gro:
                run(["ip", "netns", "exec", ns, "ethtool", "-K", dev, "gro", args.gro])
            if args.delay:
                run(["ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", dev, "root", "netem", "delay", args.delay])

        # 2. Generate ephemeral RFC 10073 keys and configs.
        key_a = tmp / "a.key"
        key_b = tmp / "b.key"
        run([str(masq_bin), "keygen", "--out", str(key_a)])
        run([str(masq_bin), "keygen", "--out", str(key_b)])
        pub_a = run([str(masq_bin), "pubkey", "--in", str(key_a)], capture=True).stdout
        pub_b = run([str(masq_bin), "pubkey", "--in", str(key_b)], capture=True).stdout

        registry = [
            {
                "name": "node-a",
                "id": 1,
                "publicKeyPem": pub_a,
                "endpoints": [],
            },
            {
                "name": "node-b",
                "id": 2,
                "publicKeyPem": pub_b,
                "endpoints": [{"id": 0, "address": "10.200.0.2:4433"}],
            },
        ]
        reg_path = tmp / "registry.json"
        reg_path.write_text(json.dumps(registry, indent=2))

        for name, key_path, cfg_path in (
            ("node-a", key_a, tmp / "a.json"),
            ("node-b", key_b, tmp / "b.json"),
        ):
            cfg = {
                "node": name,
                "listen": ":4433",
                "identity": {"privateKeyPath": str(key_path)},
                "registryPath": str(reg_path),
                "tunnel": {"mtu": args.mtu},
                "routeAdvertisement": ["0.0.0.0/0", "::/0"],
            }
            cfg_path.write_text(json.dumps(cfg, indent=2))

        # 3. Start both masq instances.
        env = os.environ.copy()
        if args.gomaxprocs:
            env["GOMAXPROCS"] = str(args.gomaxprocs)

        log_a = open(out_dir / "masq-a.log", "w")
        log_b = open(out_dir / "masq-b.log", "w")

        cmd_a = [str(masq_bin), "serve", "--config", str(tmp / "a.json")]
        cmd_b = [str(masq_bin), "serve", "--config", str(tmp / "b.json")]
        if args.pprof:
            cmd_a += ["--pprof", "127.0.0.1:6060"]
            cmd_b += ["--pprof", "127.0.0.1:6061"]

        procs.append(subprocess.Popen(ns_cmd(ns_a, cmd_a, args.affinity), env=env, stdout=log_a, stderr=subprocess.STDOUT))
        procs.append(subprocess.Popen(ns_cmd(ns_b, cmd_b, args.peer_affinity), env=env, stdout=log_b, stderr=subprocess.STDOUT))

        # Node A dials node B: A creates masq0002x0 (peer id=2) and B accepts masq0001x0 (peer id=1).
        wait_for_link(ns_a, "masq0002x0")
        wait_for_link(ns_b, "masq0001x0")
        run(["ip", "netns", "exec", ns_a, "ip", "-6", "addr", "add", "fd00:200::1/64", "dev", "masq0002x0"])
        run(["ip", "netns", "exec", ns_b, "ip", "-6", "addr", "add", "fd00:200::2/64", "dev", "masq0001x0"])
        time.sleep(0.5)

        # 4. Start iperf3 server in ns_b.
        iperf_srv = subprocess.Popen(
            ns_cmd(ns_b, ["iperf3", "-s", "-B", "fd00:200::2"], args.load_affinity),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(iperf_srv)
        time.sleep(0.5)

        # 5. Run iperf3 for each requested direction.
        summary: dict[str, dict] = {}
        for idx, direction in enumerate(directions):
            client_cmd = [
                "iperf3", "-c", "fd00:200::2", "-J",
                "-t", str(args.duration),
                "-P", str(args.streams),
            ]
            if args.protocol == "udp":
                client_cmd += ["-u", "-b", args.rate]
            if direction == "inbound":
                client_cmd += ["-R"]
            elif direction == "bidir":
                client_cmd += ["--bidir"]

            print(f"[bench] running {args.protocol} {direction} ({args.duration}s, {args.streams} streams)...", flush=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                futs = []
                if args.pprof and idx == 0:
                    prof_sec = max(2, min(args.duration - 1, 8))
                    futs.append(pool.submit(fetch_pprof, ns_a, f"http://127.0.0.1:6060/debug/pprof/profile?seconds={prof_sec}", out_dir / "node-a-cpu.prof"))
                    futs.append(pool.submit(fetch_pprof, ns_b, f"http://127.0.0.1:6061/debug/pprof/profile?seconds={prof_sec}", out_dir / "node-b-cpu.prof"))
                res = run(ns_cmd(ns_a, client_cmd, args.load_affinity), capture=True)
                for fut in futs:
                    fut.result()

            raw_path = out_dir / f"iperf3-{args.protocol}-{direction}.json"
            raw_path.write_text(res.stdout)
            data = json.loads(res.stdout)
            summary[direction] = parse_iperf_summary(data)
            print(f"[bench] {direction}: {summary[direction]}", flush=True)

            if args.pprof and idx == 0:
                fetch_pprof(ns_a, "http://127.0.0.1:6060/debug/pprof/heap", out_dir / "node-a-heap.prof")
                fetch_pprof(ns_b, "http://127.0.0.1:6061/debug/pprof/heap", out_dir / "node-b-heap.prof")

        ver = run([str(masq_bin), "--version"], check=False, capture=True).stdout.strip()
        report = {
            "config": {
                "version": ver,
                "duration": args.duration,
                "streams": args.streams,
                "protocol": args.protocol,
                "rate": args.rate if args.protocol == "udp" else None,
                "mtu": args.mtu,
                "delay": args.delay,
                "gro": args.gro,
                "affinity": args.affinity,
                "peer_affinity": args.peer_affinity,
                "load_affinity": args.load_affinity,
                "gomaxprocs": args.gomaxprocs,
            },
            "results": summary,
        }
        (out_dir / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
        print(f"[bench] results written to {out_dir}")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        run(["ip", "netns", "del", ns_a], check=False)
        run(["ip", "netns", "del", ns_b], check=False)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
