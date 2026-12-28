"""Run the repository's topology in the disposable Compose lab."""

import os
import platform
import runpy
import select
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import Crypto

REKEY_PACKETS = 10_000_000


def checked(host, args, timeout):
    with host.popen(args, text=True, stderr=subprocess.STDOUT) as proc:
        try:
            output, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        if proc.returncode:
            raise RuntimeError(f"{host.name} {args}: {output}")
        return output.strip()


def report(line, src, dst, seconds):
    # iperf 2.1.8 emits a placeholder timestamp. Keep our own UTC start time.
    stamp, client, port, server, service, stream, interval, size, bps = line.strip().split(",")
    start, end = map(float, interval.split("-"))
    if ((client, server, service) != (src, dst, "5001") or start != 0
            or end < seconds - 0.1 or int(size) <= 0 or int(bps) <= 0):
        raise ValueError(f"Unexpected iperf report: {line}")
    return port, size, interval, bps


def run(net):
    rounds = int(os.environ["ROUNDS"])
    seconds = int(os.environ["SECONDS_PER_ROUND"])
    print(f"\nLab: {platform.platform()}, Python {platform.python_version()}, "
          f"PyCryptodome {Crypto.__version__}, {os.cpu_count()} CPUs")
    subprocess.run(["dpkg-query", "-W", "iperf", "mininet", "openvswitch-switch"], check=True)
    h1, h2 = net["h1"], net["h2"]
    src, dst = h1.IP(), h2.IP()
    print(f"TCP {src} -> {dst}, {rounds} rounds of {seconds}s")
    # Allow ARP, MAC learning and the HIP exchange to settle before timing.
    print(checked(h1, ["ping", "-n", "-c", "3", "-w", "90", dst], 95))
    with net["r1"].popen(["tcpdump", "-nn", "-c", "1", "-i", "r1-eth1",
                          "ip proto 50 and src 192.168.3.1 and dst 192.168.3.2"],
                         text=True, stderr=subprocess.DEVNULL) as capture:
        try:
            time.sleep(0.3)
            print(checked(h1, ["ping", "-n", "-c", "3", "-w", "10", dst], 15))
            packet, _ = capture.communicate(timeout=5)
            if capture.returncode or not packet:
                raise RuntimeError("No ESP traffic observed on the provider link")
            print("Provider sample:", packet.strip())
        finally:
            capture.terminate()

    print("CSV,round,started_utc,client_port,bytes,sender_interval_s,sender_bps,"
          "receiver_interval_s,receiver_bps")
    with h2.popen(["stdbuf", "-oL", "iperf", "-s", "-y", "C"], text=True,
                  stderr=subprocess.STDOUT) as server:
        try:
            time.sleep(0.3)
            for index in range(1, rounds + 1):
                started = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
                line = checked(h1, ["iperf", "-c", dst, "-t", str(seconds), "-y", "C"],
                               seconds + 30)
                tx = report(line, src, dst, seconds)
                if not select.select([server.stdout], [], [], 10)[0]:
                    raise RuntimeError(f"Missing receiver report for round {index}")
                rx = report(server.stdout.readline(), src, dst, seconds)
                if tx[:2] != rx[:2]:
                    raise RuntimeError(f"Port or byte count mismatch: {tx}, {rx}")
                print("CSV", index, started, *tx, *rx[2:], sep=",", flush=True)
        finally:
            server.terminate()

    rekeys = 0
    for router in range(1, 5):
        logs = Path(f"router{router}/hipls.log").read_text()
        rekeys += logs.count("ESP rekey")
        print(f"r{router} completed ESP rekeys: {logs.count('ESP rekey complete')}, "
              f"errors: {logs.count('[ERROR]')}, critical: {logs.count('[CRITICAL]')}")
    if rekeys:
        raise RuntimeError("Unexpected ESP rekey during benchmark")
    print(f"Completed {rounds} paired reports")


if __name__ == "__main__":
    # deploy.sh has already copied the read-only sources into /lab (tmpfs).
    if Path.cwd() != Path("/lab") or os.environ.get("HIP_VPLS_MODE") != "threads":
        raise SystemExit("Use reproduction/run.sh in the threads lab")
    snapshot = os.environ.get("ROUTER_SNAPSHOT")
    if snapshot:
        print(f"Threaded router snapshot: {snapshot}")
        for i in range(1, 5):
            Path(f"router{i}").rename(f"unused-router{i}")
        subprocess.run(["tar", "-xf", "-"], check=True)

    for i in range(1, 5):
        cfg = Path(f"router{i}/hiplib/config/config.py")
        with cfg.open("a") as settings:
            settings.write(f'\nconfig["general"]["rekey_after_packets"] = {REKEY_PACKETS}\n')
        effective = runpy.run_path(str(cfg))["config"]
        # The 2024 switchd starts three worker threads unconditionally.
        mode = "threads" if snapshot else effective["switch"]["dataplane_mode"]
        limit = effective["general"]["rekey_after_packets"]
        print(f"r{i} mode={mode} rekey_after_packets={limit}")
        if mode != "threads" or limit != REKEY_PACKETS:
            raise RuntimeError(f"Unexpected settings on r{i}")
        Path(f"router{i}/hipls.log").write_text("")

    shutil.copyfile("/src/topology.py", "topology.py")
    import topology

    topology.setLogLevel("info")
    topology.CLI = run  # Replace only the interactive prompt.
    topology.run()
