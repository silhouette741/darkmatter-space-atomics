#!/usr/bin/env python3
"""Bounded cFS selected-event filter trial on the pinned sample build."""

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


SOURCE_COMMIT = "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
TO_LAB_COMMIT = "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"
CPU1_SHA256 = "90a489380f9346248b938bfa1a3d0a846691517277cf2e63a2e78f6ad28fe192"
SAMPLE_EVENT_TEXT = b"SAMPLE: NOOP command"
EVENT_MID = 0x0808
SAMPLE_HK_MID = 0x0883
EVS_HK_MID = 0x0801


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def seal(value: dict) -> str:
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def packet(mid: int, code: int, payload: bytes = b"") -> bytes:
    header = mid.to_bytes(2, "big") + b"\xc0\x00"
    header += (len(payload) + 1).to_bytes(2, "big")
    check = 0xff
    for byte in header + bytes([code, 0]) + payload:
        check ^= byte
    return header + bytes([code, check]) + payload


def filter_payload(event_id: int, mask: int | None = None) -> bytes:
    app = b"SAMPLE_APP\x00".ljust(20, b"\x00")
    # Native Linux cFS message definitions use uint16 fields in host order.
    return app + struct.pack("<H", event_id) + (struct.pack("<H", mask) if mask is not None else b"")


def collect(sock: socket.socket, rows: list[dict]) -> None:
    while True:
        try:
            data, peer = sock.recvfrom(65535)
        except BlockingIOError:
            return
        rows.append({"time": utc(), "monotonic_ns": time.monotonic_ns(),
                     "peer": list(peer), "hex": data.hex(), "sha256": sha(data), "bytes": len(data)})


def measured(rows: list[dict]) -> dict:
    frames = [bytes.fromhex(r["hex"]) for r in rows]
    event_frames = [b for b in frames if b[:2] == EVENT_MID.to_bytes(2, "big") and SAMPLE_EVENT_TEXT in b]
    hk_frames = [b for b in frames if b[:2] == SAMPLE_HK_MID.to_bytes(2, "big")]
    evs_hk_frames = [b for b in frames if b[:2] == EVS_HK_MID.to_bytes(2, "big")]
    return {"sample_events": len(event_frames), "sample_hk_packets": len(hk_frames),
            "sample_hk_hex": [b.hex() for b in hk_frames],
            "sample_hk_command_counter": hk_frames[-1][16] if hk_frames else None,
            "evs_hk_packets": len(evs_hk_frames),
            "evs_hk_command_counter": evs_hk_frames[-1][16] if evs_hk_frames else None,
            "evs_hk_error_counter": evs_hk_frames[-1][17] if evs_hk_frames else None,
            "total_packets": len(frames)}


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--source-root", type=Path, required=True)
    p.add_argument("--cpu-dir", type=Path, required=True)
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    a = p.parse_args()
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("loopback-only network namespace required")
    plan = json.loads(a.plan.read_text(encoding="utf-8"))
    if (plan.get("schema") != 1 or plan.get("runner_sha256") != sha(Path(__file__).read_bytes())
            or plan.get("cpu1_sha256") != CPU1_SHA256 or plan.get("action_cap") != 12
            or plan.get("event_id") != 3 or plan.get("wrong_event_id") != 99):
        raise SystemExit("event-filter plan differs")
    git = ["git", "-c", f"safe.directory={a.source_root}", "-C", str(a.source_root)]
    head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    dirty = subprocess.run([*git, "status", "--porcelain", "--ignore-submodules=none"], capture_output=True, text=True, check=True).stdout.strip()
    to = a.source_root / "apps/to_lab"
    to_head = subprocess.run(["git", "-c", f"safe.directory={to}", "-C", str(to), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if (head, to_head, dirty, sha((a.cpu_dir / "core-cpu1").read_bytes())) != (SOURCE_COMMIT, TO_LAB_COMMIT, "", CPU1_SHA256):
        raise SystemExit("source or runtime pin changed")
    if (not a.output_dir.is_dir() or any(path.name not in {
            "ingress.pcapng", "capture.stderr.txt"} for path in a.output_dir.iterdir())):
        raise SystemExit("output directory has prior trial artifacts")
    actions = [
        ("enable_primary", packet(0x1880, 6, b"127.0.0.1\x00".ljust(16, b"\x00"))),
        ("baseline_noop", packet(0x1882, 0)),
        ("add_wrong_filter", packet(0x1801, 15, filter_payload(99, 0xffff))),
        ("control_noop", packet(0x1882, 0)),
        ("delete_wrong_filter", packet(0x1801, 16, filter_payload(99))),
        ("add_selected_filter", packet(0x1801, 15, filter_payload(3, 0xffff))),
        ("primer_noop", packet(0x1882, 0)),
        ("suppressed_noop", packet(0x1882, 0)),
        ("suppression_hk", packet(0x1883, 0)),
        ("delete_selected_filter", packet(0x1801, 16, filter_payload(3))),
        ("recovery_noop", packet(0x1882, 0)),
        ("recovery_hk", packet(0x1883, 0)),
    ]
    expected_events = {"baseline_noop": 1, "control_noop": 2, "primer_noop": 3,
                       "suppressed_noop": 3, "recovery_noop": 4}
    expected_sample_counter = {"suppression_hk": 4, "recovery_hk": 5}
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 2234))
    receiver.setblocking(False)
    rows: list[dict] = []
    sent: list[dict] = []
    snapshots: list[dict] = []
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cfs-event-filter-") as temp:
        runtime = Path(temp) / "cpu1"
        shutil.copytree(a.cpu_dir, runtime)
        log_path = a.output_dir / "cfs.log"
        with log_path.open("wb") as log:
            proc = subprocess.Popen([str(runtime / "core-cpu1")], cwd=runtime, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                until = time.monotonic() + 8
                while time.monotonic() < until:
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
                    sent.append({"name": name, "time": utc(), "monotonic_ns": sent_ns,
                                 "hex": frame.hex(), "sha256": sha(frame)})
                    until = time.monotonic() + 4
                    while time.monotonic() < until:
                        collect(receiver, rows)
                        counts = measured(rows)
                        log_bytes = log_path.read_bytes()
                        met = True
                        if name == "enable_primary":
                            met = b"TO telemetry output enabled for IP 127.0.0.1" in log_bytes
                        if name in expected_events:
                            met = (counts["sample_events"] == expected_events[name] and
                                   log_bytes.count(SAMPLE_EVENT_TEXT) ==
                                   (3 if name == "suppressed_noop" else expected_events[name]))
                            if name == "suppressed_noop":
                                met = met and time.monotonic_ns() - sent_ns > 700_000_000
                        if name in expected_sample_counter:
                            met = counts["sample_hk_command_counter"] == expected_sample_counter[name]
                            if name == "recovery_hk":
                                met = (met and counts["evs_hk_command_counter"] == 4
                                       and counts["evs_hk_error_counter"] == 0)
                        if name in ("add_wrong_filter", "delete_wrong_filter",
                                    "add_selected_filter", "delete_selected_filter"):
                            met = time.monotonic_ns() - sent_ns > 650_000_000
                        if proc.poll() is not None:
                            raise RuntimeError(f"cFS exited after {name}")
                        if met:
                            break
                        time.sleep(0.01)
                    else:
                        raise RuntimeError(f"stage {name} did not reach expected witnesses: {counts}")
                    snapshots.append({"name": name, "monotonic_ns": time.monotonic_ns(),
                                      "counts": counts, "log_sample_events": log_bytes.count(SAMPLE_EVENT_TEXT),
                                      "alive": proc.poll() is None})
                    if time.monotonic() - started > plan["wall_time_cap_seconds"]:
                        raise RuntimeError("cFS event-filter wall-time cap exceeded")
            finally:
                sender.close()
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=2)
                collect(receiver, rows)
                receiver.close()
        (a.output_dir / "collector.json").write_text(json.dumps(rows, indent=2) + "\n")
        result = {"schema": 1, "kind": "cfs_sample_selected_event_filter_trial",
                  "plan_sha256": sha(a.plan.read_bytes()), "runner_sha256": sha(Path(__file__).read_bytes()),
                  "source_commit": head, "to_lab_commit": to_head,
                  "cpu1_sha256": CPU1_SHA256, "network_interfaces": [name for _, name in socket.if_nameindex()],
                  "action_cap": 12, "sent": sent, "snapshots": snapshots,
                  "final": measured(rows), "process_exit": proc.returncode,
                  "elapsed_seconds": round(time.monotonic() - started, 3),
                  "log_sha256": sha(log_path.read_bytes()),
                  "collector_sha256": sha((a.output_dir / "collector.json").read_bytes()),
                  "verdict": "SELECTED_EVENT_FILTER_AND_RECOVERY_OBSERVED"}
        result["report_seal"] = {"sha256": seal(result)}
        (a.output_dir / "run-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"verdict": result["verdict"], "sample_events": result["final"]["sample_events"],
                          "sample_counter": result["final"]["sample_hk_command_counter"],
                          "elapsed_seconds": result["elapsed_seconds"]}))


if __name__ == "__main__":
    main()
