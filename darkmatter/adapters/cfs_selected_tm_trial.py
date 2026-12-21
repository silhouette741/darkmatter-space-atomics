#!/usr/bin/env python3
"""Bounded TO_LAB event-stream suppression with a live HK witness."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT_COMMIT = "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
TO_LAB_COMMIT = "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"
SAMPLE_NOOP = b"SAMPLE: NOOP command"
EVENT_MID = 0x0808
TO_HK_MID = 0x0880


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def packet(mid: int, code: int, payload: bytes = b"") -> bytes:
    header = mid.to_bytes(2, "big") + b"\xc0\x00"
    header += (len(payload) + 1).to_bytes(2, "big")
    check = 0xff
    for byte in header + bytes([code, 0]) + payload:
        check ^= byte
    return header + bytes([code, check]) + payload


def bad_length(frame: bytes) -> bytes:
    changed = bytearray(frame)
    changed[5] += 1
    changed[7] = 0xff
    for byte in changed[:7] + changed[8:]:
        changed[7] ^= byte
    return bytes(changed)


def drain(sock: socket.socket, records: list[dict]) -> None:
    while True:
        try:
            data, peer = sock.recvfrom(65535)
        except BlockingIOError:
            return
        records.append({"received_at_monotonic_ns": time.monotonic_ns(),
                        "received_at_utc": utc(), "peer": list(peer),
                        "hex": data.hex(), "sha256": hashlib.sha256(data).hexdigest(),
                        "bytes": len(data)})


def counts(log_path: Path, records: list[dict]) -> dict:
    log = log_path.read_bytes()
    frames = [bytes.fromhex(row["hex"]) for row in records]
    return {"app_sample_noops": log.count(SAMPLE_NOOP),
            "collector_sample_noops": sum(SAMPLE_NOOP in frame for frame in frames),
            "collector_to_hk_packets": sum(frame[:2] == TO_HK_MID.to_bytes(2, "big")
                                           for frame in frames),
            "collector_packet_count": len(frames)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpu-dir", type=Path, required=True)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    args = ap.parse_args()
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("loopback-only network namespace required")
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    if (plan.get("schema") != 1 or plan.get("runner_sha256") != sha(Path(__file__))
            or plan.get("cpu1_sha256") != sha(args.cpu_dir / "core-cpu1")
            or plan.get("event_mid") != EVENT_MID
            or plan.get("health_mid") != TO_HK_MID
            or plan.get("action_cap") != 11):
        raise SystemExit("suppression plan or source pin differs")
    git = ["git", "-c", f"safe.directory={args.source_root}", "-C", str(args.source_root)]
    head = subprocess.run([*git, "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    to_head = subprocess.run(["git", "-c", f"safe.directory={args.source_root / 'apps/to_lab'}", "-C", str(args.source_root / "apps/to_lab"),
                              "rev-parse", "HEAD"], capture_output=True, text=True,
                             check=True).stdout.strip()
    dirty = subprocess.run([*git, "status", "--porcelain", "--ignore-submodules=none"],
                           capture_output=True, text=True, check=True).stdout.strip()
    if head != ROOT_COMMIT or to_head != TO_LAB_COMMIT or dirty:
        raise SystemExit("cFS source checkout is not the pinned clean commit")
    output = args.output_dir
    if (not output.is_dir() or any(path.name not in {
            "ingress.pcapng", "capture.stderr.txt"} for path in output.iterdir())):
        raise SystemExit("output directory has prior trial artifacts")
    primary = packet(0x1880, 6, b"127.0.0.1\x00".ljust(16, b"\x00"))
    noop = packet(0x1882, 0)
    hk = packet(0x1881, 0)
    remove = packet(0x1880, 4, struct.pack("<I", EVENT_MID))
    malformed = bad_length(remove)
    add = packet(0x1880, 2, struct.pack("<IBBBx", EVENT_MID, 0, 0, 16))
    actions = [
        ("enable_primary", primary), ("baseline_hk", hk),
        ("baseline_noop", noop), ("malformed_remove", malformed),
        ("control_noop", noop), ("remove_events", remove),
        ("suppressed_noop", noop), ("suppression_hk", hk),
        ("restore_events", add), ("recovery_noop_1", noop),
        ("recovery_noop_2", noop),
    ]
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 2234))
    receiver.setblocking(False)
    records: list[dict] = []
    sent: list[dict] = []
    snapshots: list[dict] = []
    log_path = output / "cfs.log"
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cfs-selected-tm-") as temp:
        runtime = Path(temp) / "cpu1"
        shutil.copytree(args.cpu_dir, runtime)
        with log_path.open("wb") as log:
            proc = subprocess.Popen([str(runtime / "core-cpu1")], cwd=runtime,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    start_new_session=True)
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                ready_until = time.monotonic() + 8
                while time.monotonic() < ready_until:
                    if proc.poll() is not None:
                        raise RuntimeError("cFS exited during startup")
                    if b"CI_LAB listening on UDP port: 1234" in log_path.read_bytes():
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("CI_LAB readiness not observed")
                time.sleep(0.25)
                for name, frame in actions:
                    sent_ns = time.monotonic_ns()
                    sender.sendto(frame, ("127.0.0.1", 1234))
                    sent.append({"name": name, "sent_at_monotonic_ns": sent_ns,
                                 "hex": frame.hex(),
                                 "sha256": hashlib.sha256(frame).hexdigest()})
                    expected = {
                        "baseline_hk": (0, 0, 1),
                        "baseline_noop": (1, 1, 1),
                        "control_noop": (2, 2, 1),
                        "suppressed_noop": (3, 2, 1),
                        "suppression_hk": (3, 2, 2),
                        "recovery_noop_1": (4, 3, 2),
                        "recovery_noop_2": (5, 4, 2),
                    }.get(name)
                    marker = {
                        "enable_primary": b"TO telemetry output enabled for IP 127.0.0.1",
                        "remove_events": b"TO RemovePkt 0x808",
                        "restore_events": b"TO AddPkt 0x808",
                    }.get(name)
                    until = time.monotonic() + 3
                    while time.monotonic() < until:
                        drain(receiver, records)
                        if proc.poll() is not None:
                            raise RuntimeError(f"cFS exited at {name}")
                        measured = counts(log_path, records)
                        target_met = (expected is None or
                                      tuple(measured[key] for key in (
                                          "app_sample_noops", "collector_sample_noops",
                                          "collector_to_hk_packets")) == expected)
                        marker_met = marker is None or marker in log_path.read_bytes()
                        if name == "malformed_remove":
                            marker_met = time.monotonic_ns() - sent_ns >= 200_000_000
                        if name == "suppressed_noop" and target_met:
                            target_met = time.monotonic_ns() - sent_ns >= 600_000_000
                        if target_met and marker_met:
                            break
                        time.sleep(0.01)
                    else:
                        raise RuntimeError(f"stage {name} did not reach expected witnesses")
                    snapshots.append({"name": name,
                                      "observed_at_monotonic_ns": time.monotonic_ns(),
                                      "counts": counts(log_path, records),
                                      "process_alive": proc.poll() is None})
                    if time.monotonic() - start > 30:
                        raise RuntimeError("trial wall-time cap exceeded")
            finally:
                sender.close()
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=2)
                drain(receiver, records)
                (output / "collector.json").write_text(
                    json.dumps(records, indent=2) + "\n", encoding="utf-8")
                receiver.close()
    telemetry_path = output / "collector.json"
    telemetry_path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    result = {"schema": 1, "kind": "cfs_sample_selected_tm_suppression_trial",
              "plan_sha256": sha(args.plan), "runner_sha256": sha(Path(__file__)),
              "source_commit": head, "to_lab_commit": to_head,
              "cpu1_sha256": sha(args.cpu_dir / "core-cpu1"),
              "network_interfaces": [name for _, name in socket.if_nameindex()],
              "sent": sent, "snapshots": snapshots,
              "final_counts": counts(log_path, records),
              "log_sha256": sha(log_path), "collector_sha256": sha(telemetry_path),
              "process_exit": proc.returncode,
              "elapsed_seconds": round(time.monotonic() - start, 3),
              "verdict": "SELECTED_TM_SUPPRESSION_AND_RECOVERY_OBSERVED"}
    result["report_seal"] = {"sha256": hashlib.sha256(json.dumps(
        result, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
    (output / "run-result.json").write_text(json.dumps(result, indent=2,
                                                       sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"verdict": result["verdict"],
                      "final_counts": result["final_counts"],
                      "elapsed_seconds": result["elapsed_seconds"]}))


if __name__ == "__main__":
    main()
