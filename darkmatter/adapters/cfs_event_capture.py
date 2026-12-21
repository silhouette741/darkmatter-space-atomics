"""Capture independent loopback ingress during the bounded cFS event-filter trial."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seal(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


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
    if (plan.get("schema") != 1 or plan.get("capture_wrapper_sha256") != sha(Path(__file__))
            or plan.get("capture_interface") != "lo"
            or plan.get("capture_filter") != "udp dst port 1234"
            or plan.get("action_cap") != 12):
        raise SystemExit("capture plan differs")
    output = args.output_dir
    output.mkdir(parents=True, exist_ok=False)
    pcap = output / "ingress.pcapng"
    capture_dir = Path(tempfile.mkdtemp(prefix="darkmatter-cfs-capture-"))
    capture_dir.chmod(0o777)
    capture_pcap = capture_dir / "ingress.pcapng"
    stderr = output / "capture.stderr.txt"
    started = time.monotonic()
    with stderr.open("wb") as err:
        capture = subprocess.Popen(
            ["dumpcap", "-i", "lo", "-f", "udp dst port 1234", "-w", str(capture_pcap)],
            stdout=subprocess.DEVNULL, stderr=err)
        try:
            until = time.monotonic() + 4
            while capture.poll() is None and not capture_pcap.is_file() and time.monotonic() < until:
                time.sleep(0.1)
            if capture.poll() is not None or not capture_pcap.is_file():
                raise RuntimeError("independent ingress capture did not start")
            trial = subprocess.run(
                [sys.executable, "-m", "darkmatter.adapters.cfs_event_trial",
                 "--cpu-dir", str(args.cpu_dir), "--source-root", str(args.source_root),
                 "--plan", str(args.plan), "--output-dir", str(output)],
                capture_output=True, text=True, timeout=60)
        finally:
            capture.terminate()
            try:
                capture.wait(timeout=3)
            except subprocess.TimeoutExpired:
                capture.kill()
                capture.wait(timeout=3)
    if capture_pcap.is_file():
        shutil.copyfile(capture_pcap, pcap)
        capture_pcap.unlink()
    capture_dir.rmdir()
    if trial.returncode:
        (output / "trial.stderr.txt").write_text(trial.stderr, encoding="utf-8")
        (output / "trial.stdout.txt").write_text(trial.stdout, encoding="utf-8")
        raise RuntimeError(f"cFS event-filter trial stopped: {trial.stderr[-1000:]}")
    if pcap.stat().st_size < 100:
        raise RuntimeError("ingress capture is empty")
    extracted = subprocess.run(
        ["tshark", "-r", str(pcap), "-Y", "udp.dstport == 1234", "-T", "fields",
         "-e", "frame.time_epoch", "-e", "udp.payload"],
        capture_output=True, text=True, check=True)
    rows = []
    for line in extracted.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 2 or not fields[1].strip():
            continue
        raw = bytes.fromhex(fields[1].replace(":", ""))
        rows.append({"epoch_seconds": fields[0], "hex": raw.hex(),
                     "sha256": hashlib.sha256(raw).hexdigest()})
    ingress = output / "ingress-packets.json"
    ingress.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    result = output / "run-result.json"
    manifest = {
        "schema": 1, "kind": "cfs_sample_selected_event_independent_ingress_capture",
        "plan_sha256": sha(args.plan), "trial_result_sha256": sha(result),
        "pcap_sha256": sha(pcap), "ingress_packets_sha256": sha(ingress),
        "capture_stderr_sha256": sha(stderr), "capture_interface": "lo",
        "capture_filter": "udp dst port 1234",
        "network_interfaces": [name for _, name in socket.if_nameindex()],
        "packet_rows": len(rows), "trial_returncode": trial.returncode,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "completed_utc": datetime.now(timezone.utc).isoformat(),
        "trial_stdout": trial.stdout.strip(),
    }
    manifest["report_seal"] = {"sha256": seal(manifest)}
    (output / "capture-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"trial": json.loads(trial.stdout), "ingress_packet_rows": len(rows)}))


if __name__ == "__main__":
    main()
