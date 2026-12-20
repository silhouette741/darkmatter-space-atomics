#!/usr/bin/env python3
"""Bounded TO_LAB destination trial inside a loopback-only Linux namespace.

This examines a sample UDP application's ground visibility. It does not
exercise a spacecraft link, SDLS, RF, or an operational command authority.
"""

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from darkmatter.adapters.cfs_view_review import packet


NOOP_TEXT = b"SAMPLE: NOOP command"
EXPECTED_ROOT = "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
EXPECTED_TO_LAB = "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def git_head(path):
    return subprocess.check_output(["git", "-c", f"safe.directory={path}", "-C", str(path),
                                    "rev-parse", "HEAD"], text=True).strip()


def retarget(address):
    return packet(0x1880, 6, address.encode("ascii") + b"\x00" * (16 - len(address)))


def bad_length(frame):
    changed = bytearray(frame)
    changed[5] += 1
    changed[7] = 0xff
    for byte in changed[:7] + changed[8:]:
        changed[7] ^= byte
    return bytes(changed)


def drain(sock, records):
    while True:
        try:
            data, peer = sock.recvfrom(65535)
        except BlockingIOError:
            break
        records.append({"received_utc": utc(), "peer": list(peer), "bytes": len(data),
                        "hex": data.hex(), "sha256": sha(data)})


def counts(log_path, primary, alternate):
    log_count = log_path.read_bytes().count(NOOP_TEXT)
    telemetry = lambda records: sum(NOOP_TEXT in bytes.fromhex(row["hex"]) for row in records)
    return {"app_noop": log_count, "primary_noop": telemetry(primary),
            "alternate_noop": telemetry(alternate)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cpu-dir", type=Path, required=True)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument("--expected-binary-sha256", required=True)
    args = ap.parse_args()
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("trial requires a loopback-only network namespace")
    if git_head(args.source_root) != EXPECTED_ROOT or git_head(args.source_root / "apps/to_lab") != EXPECTED_TO_LAB:
        raise SystemExit("cFS or TO_LAB source commit differs from reviewed pin")
    binary = args.cpu_dir / "core-cpu1"
    if sha(binary.read_bytes()) != args.expected_binary_sha256:
        raise SystemExit("cFS binary differs from declared pin")
    if args.output_dir.exists():
        raise SystemExit("output directory already exists")
    args.output_dir.mkdir(parents=True)
    valid_noop = packet(0x1882, 0)
    primary_enable = retarget("127.0.0.1")
    alternate_enable = retarget("127.0.0.2")
    malformed = bad_length(alternate_enable)
    actions = [
        ("enable_primary", primary_enable), ("baseline_noop", valid_noop),
        ("malformed_retarget", malformed), ("control_noop", valid_noop),
        ("retarget_alternate", alternate_enable), ("diverted_noop", valid_noop),
        ("restore_primary", primary_enable), ("recovery_noop_1", valid_noop),
        ("recovery_noop_2", valid_noop),
    ]
    plan = {"schema": 1, "kind": "cfs_view_diversion_plan", "created_utc": utc(),
            "scope": "isolated loopback ci_lab/to_lab UDP sample mission",
            "source_root_commit": EXPECTED_ROOT, "to_lab_commit": EXPECTED_TO_LAB,
            "binary_sha256": args.expected_binary_sha256, "action_cap": 9,
            "stages": [{"name": name, "frame_sha256": sha(frame)} for name, frame in actions],
            "stop": "any missing expected app/collector event, process exit, or 3-second stage timeout",
            "recovery": "two further no-ops reach original collector after destination restoration"}
    write_json(args.output_dir / "plan.json", plan)
    plan_bytes = (args.output_dir / "plan.json").read_bytes()
    write_json(args.output_dir / "registration.json", {
        "schema": 1, "plan_sha256": sha(plan_bytes), "registered_utc": utc(),
        "binary_sha256": args.expected_binary_sha256,
        "collector_bindings": ["127.0.0.1:2234", "127.0.0.2:2234"],
        "collector_clock": "same-host UTC; no calibrated cross-host latency claim"})
    primary, alternate = [], []
    primary_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    alternate_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    primary_sock.bind(("127.0.0.1", 2234))
    alternate_sock.bind(("127.0.0.2", 2234))
    for sock in (primary_sock, alternate_sock):
        sock.setblocking(False)
    sent = []
    snapshots = []
    with tempfile.TemporaryDirectory(prefix="cfs-view-") as temp:
        cpu = Path(temp) / "cpu1"
        shutil.copytree(args.cpu_dir, cpu)
        log_path = args.output_dir / "cfs.log"
        with log_path.open("wb") as log:
            proc = subprocess.Popen([str(cpu / "core-cpu1")], cwd=cpu,
                                    stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError("cFS exited during startup")
                    if b"CI_LAB listening on UDP port: 1234" in log_path.read_bytes():
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("CI_LAB readiness not observed")
                time.sleep(0.25)
                expected = {
                    "baseline_noop": (1, 1, 0), "control_noop": (2, 2, 0),
                    "diverted_noop": (3, 2, 1), "recovery_noop_1": (4, 3, 1),
                    "recovery_noop_2": (5, 4, 1),
                }
                for name, frame in actions:
                    sender.sendto(frame, ("127.0.0.1", 1234))
                    sent_mono = time.monotonic()
                    sent.append({"name": name, "sent_utc": utc(), "hex": frame.hex(),
                                 "sha256": sha(frame)})
                    wanted = expected.get(name)
                    destination_event = {
                        "enable_primary": (b"TO telemetry output enabled for IP 127.0.0.1", 1),
                        "retarget_alternate": (b"TO telemetry output enabled for IP 127.0.0.2", 1),
                        "restore_primary": (b"TO telemetry output enabled for IP 127.0.0.1", 2),
                    }.get(name)
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        drain(primary_sock, primary)
                        drain(alternate_sock, alternate)
                        if proc.poll() is not None:
                            raise RuntimeError("cFS exited before recovery")
                        if destination_event is not None:
                            marker, count = destination_event
                            ready = (log_path.read_bytes().count(marker) >= count
                                     and time.monotonic() - sent_mono >= 0.15)
                        elif name == "malformed_retarget":
                            ready = time.monotonic() - sent_mono >= 0.2
                        else:
                            ready = True
                        if ready and (wanted is None or tuple(counts(log_path, primary, alternate).values()) == wanted):
                            break
                        time.sleep(0.02)
                    else:
                        raise RuntimeError(f"stage {name} did not reach expected independent witnesses")
                    snapshots.append({"name": name, "observed_utc": utc(),
                                      "counts": counts(log_path, primary, alternate),
                                      "process_alive": proc.poll() is None})
            finally:
                sender.close()
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
                drain(primary_sock, primary)
                drain(alternate_sock, alternate)
                primary_sock.close()
                alternate_sock.close()
    write_json(args.output_dir / "primary.json", primary)
    write_json(args.output_dir / "alternate.json", alternate)
    summary = {"schema": 1, "kind": "cfs_view_diversion_trial", "ended_utc": utc(),
               "plan_sha256": sha(plan_bytes), "sent": sent, "snapshots": snapshots,
               "process_exit": proc.returncode, "final_counts": counts(log_path, primary, alternate),
               "interpretation": "sample UDP telemetry destination changed; app processed commands during original-collector gap"}
    write_json(args.output_dir / "summary.json", summary)
    files = sorted(path for path in args.output_dir.iterdir() if path.is_file())
    write_json(args.output_dir / "evidence-manifest.json", {
        "schema": 1, "kind": "cfs_view_diversion_evidence", "files": [
            {"name": path.name, "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}
            for path in files]})
    print(json.dumps({"status": "trial_completed", "counts": summary["final_counts"],
                      "manifest_sha256": sha((args.output_dir / "evidence-manifest.json").read_bytes())}))


if __name__ == "__main__":
    main()
