#!/usr/bin/env python3
"""Controlled cFS sample-app packet trial in a loopback-only network namespace.

Run inside a namespace with only `lo` available.
This exercises the cFS lab UDP apps, not a spacecraft data link or SDLS.
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def packet(mid, code, payload=b"", corrupt_checksum=False):
    """cFS sample header and XOR checksum, matching MiniCmdUtil in cFS."""
    header = mid.to_bytes(2, "big") + b"\xc0\x00"
    header += (len(payload) + 1).to_bytes(2, "big")
    checksum = 0xFF
    for byte in header + bytes([code, 0]) + payload:
        checksum ^= byte
    if corrupt_checksum:
        checksum ^= 0x01
    return header + bytes([code, checksum]) + payload


def drain(sock, captured):
    while True:
        try:
            data, peer = sock.recvfrom(65535)
        except BlockingIOError:
            return
        captured.append({
            "relative_s": round(time.monotonic() - captured.start, 4),
            "received_at_utc": utc(),
            "source": list(peer),
            "length": len(data),
            "hex": data.hex(),
            "sha256": sha256(data),
            "sample_noop_text": b"SAMPLE: NOOP command" in data,
        })


class Captures(list):
    pass


def run_case(name, commands, cpu_dir, output_dir):
    started_utc = utc()
    with tempfile.TemporaryDirectory(prefix="cfs-trial-") as temp:
        case_dir = Path(temp) / "cpu1"
        shutil.copytree(cpu_dir, case_dir)
        log_path = output_dir / f"{name}.cfs.log"
        capture_path = output_dir / f"{name}.telemetry.json"
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 2234))
        receiver.setblocking(False)
        captured = Captures()
        captured.start = time.monotonic()
        captured.start_utc = utc()
        with log_path.open("wb") as log:
            process = subprocess.Popen(
                [str(case_dir / "core-cpu1")], cwd=case_dir,
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
            )
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sent = []
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError(f"cFS exited during startup: {process.returncode}")
                    if b"CI_LAB listening on UDP port: 1234" in log_path.read_bytes():
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("CI_LAB did not report readiness")
                time.sleep(0.35)
                enable = packet(0x1880, 6, b"127.0.0.1\x00".ljust(16, b"\x00"))
                sender.sendto(enable, ("127.0.0.1", 1234))
                sent.append({"role": "telemetry_enable", "hex": enable.hex(), "sha256": sha256(enable),
                             "sent_at_utc": utc()})
                until = time.monotonic() + 0.55
                while time.monotonic() < until:
                    drain(receiver, captured)
                    time.sleep(0.02)
                for role, value in commands:
                    sender.sendto(value, ("127.0.0.1", 1234))
                    sent.append({"role": role, "hex": value.hex(), "sha256": sha256(value),
                                 "sent_at_utc": utc()})
                    until = time.monotonic() + 0.35
                    while time.monotonic() < until:
                        drain(receiver, captured)
                        time.sleep(0.02)
                until = time.monotonic() + 1.1
                while time.monotonic() < until:
                    drain(receiver, captured)
                    time.sleep(0.02)
            finally:
                sender.close()
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
                drain(receiver, captured)
                captured.end_utc = utc()
                receiver.close()
        capture_path.write_text(json.dumps(captured, indent=2) + "\n")
        log_bytes = log_path.read_bytes()
        return {
            "name": name,
            "runtime_epoch": secrets.token_hex(12),
            "case_started_utc": started_utc,
            "collector_started_utc": captured.start_utc,
            "collector_ended_utc": captured.end_utc,
            "case_ended_utc": utc(),
            "sent": sent,
            "event_noop_count": log_bytes.count(b"SAMPLE: NOOP command"),
            "telemetry_packet_count": len(captured),
            "telemetry_noop_packet_count": sum(x["sample_noop_text"] for x in captured),
            "log": log_path.name,
            "log_sha256": sha256(log_bytes),
            "telemetry_capture": capture_path.name,
            "process_exit": process.returncode,
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpu-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--expected-binary-sha256", required=True)
    parser.add_argument("--detector-rules", type=Path, required=True)
    args = parser.parse_args()
    interfaces = [name for _, name in socket.if_nameindex()]
    if interfaces != ["lo"]:
        raise SystemExit(f"Expected a loopback-only namespace; found {interfaces}")
    binary = (args.cpu_dir / "core-cpu1").read_bytes()
    if sha256(binary) != args.expected_binary_sha256:
        raise SystemExit("cFS runtime digest differs from approved pin")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    rules = json.loads(args.detector_rules.read_text(encoding="utf-8"))
    if (rules.get("schema") != 1 or len(rules.get("rules", [])) != 1
            or rules["rules"][0].get("rule_id") != "repeat_sample_noop_telemetry"):
        raise SystemExit("detector rule is not the reviewed cFS no-op candidate")
    rules_bytes = (json.dumps(rules, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (args.output_dir / "rules.json").write_bytes(rules_bytes)
    rules_sha = sha256(canonical(rules))
    contract = {"schema": 1, "rules_sha256": rules_sha, "bindings": [{
        "target_id": "cfs-v7.0.1-sample-udp", "rule_id": "repeat_sample_noop_telemetry",
        "sources": [{"event_type": "lab.cfs_sample_noop_telemetry",
                     "source_id": "cfs-udp-telemetry"}]}]}
    contract_bytes = (json.dumps(contract, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (args.output_dir / "source-contract.json").write_bytes(contract_bytes)
    valid = packet(0x1882, 0)
    bad_checksum = packet(0x1882, 0, corrupt_checksum=True)
    bad_length = bytearray(valid[:4] + b"\x00\x02" + valid[6:])
    bad_length[7] = 0xFF
    for byte in bad_length[:7]:
        bad_length[7] ^= byte
    cases = [
        ("baseline", []),
        ("valid_noop", [("sample_noop", valid)]),
        ("bad_checksum", [("bad_checksum", bad_checksum)]),
        ("bad_length", [("bad_length", bytes(bad_length))]),
        ("identical_replay", [("first", valid), ("repeat", valid)]),
    ]
    secrets.SystemRandom().shuffle(cases)
    cases.append(("recovery_baseline", []))
    plan = {"schema": 1, "frozen_at_utc": utc(), "binary_sha256": sha256(binary),
            "cases": [{"name": name, "label": "positive" if name == "identical_replay" else "negative",
                       "command_hashes": [sha256(value) for _, value in commands]}
                      for name, commands in cases]}
    plan_bytes = (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (args.output_dir / "sealed-plan.json").write_bytes(plan_bytes)
    registration = {"schema": 1, "frozen_at_utc": utc(), "binary_sha256": sha256(binary),
                    "rules_sha256": rules_sha, "source_contract_sha256": sha256(canonical(contract)),
                    "sealed_plan_file_sha256": sha256(plan_bytes),
                    "scope": "loopback-only cFS sample ci_lab/to_lab; same-host collector clock"}
    (args.output_dir / "registration.json").write_text(json.dumps(registration, indent=2, sort_keys=True) + "\n")
    results = [run_case(name, commands, args.cpu_dir, args.output_dir) for name, commands in cases]
    summary = {
        "timestamp_utc": utc(),
        "scope": "cFS sample-app over ci_lab/to_lab UDP, isolated loopback namespace",
        "interfaces": interfaces,
        "binary_sha256": sha256(binary),
        "sealed_plan_sha256": sha256(plan_bytes),
        "cases": results,
    }
    (args.output_dir / "trial-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({"binary_sha256": summary["binary_sha256"], "cases": [
        {k: case[k] for k in ("name", "event_noop_count", "telemetry_packet_count", "telemetry_noop_packet_count")}
        for case in results
    ]}, indent=2))


if __name__ == "__main__":
    main()
