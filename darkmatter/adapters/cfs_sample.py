"""One fresh contained replay atomic on NASA cFS's sample UDP applications."""

from __future__ import annotations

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

from darkmatter.core import DarkMatterError, RunContext, read, save, sha

NOOP_TEXT = b"SAMPLE: NOOP command"
PORT_CI, PORT_TO = 1234, 2234


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def packet(mid: int, code: int, seq: int, payload: bytes = b"") -> bytes:
    header = mid.to_bytes(2, "big") + (0xC000 | seq).to_bytes(2, "big")
    header += (len(payload) + 1).to_bytes(2, "big")
    raw = header + bytes([code, 0]) + payload
    checksum = 0xff
    for byte in raw:
        checksum ^= byte
    return header + bytes([code, checksum]) + payload


def runtime_digest(path: Path) -> str:
    paths = list(path.rglob("*"))
    if any(p.is_symlink() for p in paths):
        raise DarkMatterError("runtime contains a linked file")
    entries = {p.relative_to(path).as_posix(): sha(p) for p in paths if p.is_file()}
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _drain(sock: socket.socket, captured: list) -> None:
    while True:
        try:
            data, peer = sock.recvfrom(65535)
        except BlockingIOError:
            return
        captured.append({"hex": data.hex(), "sha256": hashlib.sha256(data).hexdigest(),
                         "peer": [peer[0], peer[1]], "received_utc": utc()})


def _pcap_packets(path: Path) -> list[tuple[str, bytes]]:
    raw = subprocess.check_output(["tshark", "-r", str(path), "-Y", "udp", "-T", "fields",
                                   "-e", "ip.src", "-e", "ip.dst", "-e", "udp.dstport",
                                   "-e", "data"], text=True, stderr=subprocess.DEVNULL)
    packets = []
    for line in raw.splitlines():
        source, destination, port, payload = line.split("\t")
        if source != "127.0.0.1" or destination != "127.0.0.1":
            raise DarkMatterError("non-loopback packet in cFS evidence")
        packets.append((port, bytes.fromhex(payload)))
    return packets


def _epoch(runtime: Path, folder: Path, name: str, commands: list[tuple[str, bytes]],
           *, expected_events: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="darkmatter-cfs-") as temp:
        cpu = Path(temp) / "cpu1"
        shutil.copytree(runtime, cpu)
        log_path = folder / f"{name}.cfs.log"
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", PORT_TO))
        receiver.setblocking(False)
        captured: list[dict] = []
        sent: list[dict] = []
        checkpoints: list[dict] = []
        capture_stderr = (folder / f"{name}.capture.stderr.txt").open("w")
        capture = subprocess.Popen(["dumpcap", "-i", "lo", "-f", "udp port 1234 or udp port 2234",
                                    "-w", str(folder / f"{name}.pcapng")],
                                   stdout=subprocess.DEVNULL, stderr=capture_stderr)
        process = None
        runtime_epoch = secrets.token_hex(12)
        try:
            time.sleep(.8)
            if capture.poll() is not None:
                raise DarkMatterError("packet capture did not start")
            with log_path.open("wb") as log:
                process = subprocess.Popen([str(cpu / "core-cpu1")], cwd=cpu,
                                           stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise DarkMatterError("cFS exited during startup")
                    if b"CI_LAB listening on UDP port: 1234" in log_path.read_bytes():
                        break
                    time.sleep(.05)
                else:
                    raise DarkMatterError("cFS sample command ingress did not start")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    setup = packet(0x1880, 6, 0, b"127.0.0.1\x00".ljust(16, b"\x00"))
                    sender.sendto(setup, ("127.0.0.1", PORT_CI))
                    sent.append({"role": "telemetry_enable", "hex": setup.hex(),
                                 "sha256": hashlib.sha256(setup).hexdigest()})
                    time.sleep(.5)
                    _drain(receiver, captured)
                    checkpoints.append({"stage": "baseline", "log_noop_count": log_path.read_bytes().count(NOOP_TEXT),
                                        "telemetry_noop_count": sum(NOOP_TEXT in bytes.fromhex(x["hex"]) for x in captured)})
                    for role, frame in commands:
                        sender.sendto(frame, ("127.0.0.1", PORT_CI))
                        sent.append({"role": role, "hex": frame.hex(),
                                     "sha256": hashlib.sha256(frame).hexdigest()})
                        deadline = time.monotonic() + 3
                        target = len([x for x in sent if x["role"] != "telemetry_enable"])
                        while time.monotonic() < deadline:
                            _drain(receiver, captured)
                            if (log_path.read_bytes().count(NOOP_TEXT) >= target
                                    and sum(NOOP_TEXT in bytes.fromhex(x["hex"]) for x in captured) >= target):
                                break
                            time.sleep(.02)
                        checkpoints.append({"stage": role, "log_noop_count": log_path.read_bytes().count(NOOP_TEXT),
                                            "telemetry_noop_count": sum(NOOP_TEXT in bytes.fromhex(x["hex"]) for x in captured)})
                    time.sleep(.25)
                    _drain(receiver, captured)
        finally:
            if process is not None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
            capture.send_signal(signal.SIGINT)
            try:
                capture.wait(timeout=5)
            except subprocess.TimeoutExpired:
                capture.kill()
                capture.wait(timeout=2)
            capture_stderr.close()
            _drain(receiver, captured)
            receiver.close()
        save(folder / f"{name}.telemetry.json", {"packets": captured})
        save(folder / f"{name}.sent.json", {"packets": sent, "checkpoints": checkpoints})
        if checkpoints[-1]["log_noop_count"] != expected_events or checkpoints[-1]["telemetry_noop_count"] != expected_events:
            raise DarkMatterError("flight log or separate telemetry witness differs")
        return {"epoch": name, "runtime_epoch": runtime_epoch, "flight_pid": process.pid,
                "sent_count": len(sent), "checkpoints": checkpoints,
                "log_sha256": sha(log_path), "pcap_sha256": sha(folder / f"{name}.pcapng"),
                "telemetry_sha256": sha(folder / f"{name}.telemetry.json")}


class CfsSampleAdapter:
    adapter_id = "cfs-sample"
    environment = "isolated_cfs_sample_udp"
    active_target = True

    def run(self, context: RunContext) -> dict:
        if context.target is None:
            raise DarkMatterError("pinned cFS target manifest required")
        if sorted(name for _, name in socket.if_nameindex()) != ["lo"]:
            raise DarkMatterError("run cFS adapter inside a loopback-only network namespace")
        target = read(context.target)
        if (target.get("schema") != 1 or target.get("kind") != "darkmatter_cfs_sample_target"
                or target.get("target_id") != "cfs-v7.0.1-sample-udp"):
            raise DarkMatterError("unapproved cFS sample target manifest")
        runtime = Path(target["runtime_dir"]).resolve(strict=True)
        binary = runtime / "core-cpu1"
        if (sha(binary) != target["binary_sha256"] or
                runtime_digest(runtime) != target["runtime_tree_sha256"]):
            raise DarkMatterError("cFS runtime drift")
        source = Path(target["source_dir"]).resolve(strict=True)
        git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
        commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        dirty = subprocess.check_output(git + ["status", "--porcelain",
                                         "--ignore-submodules=none"], text=True).strip()
        if commit != target["source_commit"] or dirty:
            raise DarkMatterError("cFS source revision drift")
        folder = context.output / "evidence"
        folder.mkdir()
        shutil.copyfile(context.target, folder / "target.json")
        first = packet(0x1882, 0, 201)
        repeat = first
        control = packet(0x1882, 0, 202)
        (folder / "first_frame.bin").write_bytes(first)
        (folder / "control_frame.bin").write_bytes(control)
        main = _epoch(runtime, folder, "trial", [("first_noop", first), ("identical_replay", repeat),
                                                  ("new_sequence_control", control)], expected_events=3)
        recovery = _epoch(runtime, folder, "recovery", [], expected_events=0)
        return {"schema": 1, "adapter_id": self.adapter_id, "environment": self.environment,
                "atomic_id": context.atomic["id"], "sparta_subtechnique": context.atomic["sparta_subtechnique"],
                "target_id": target["target_id"], "build_sha256": target["binary_sha256"],
                "main": main, "recovery": recovery, "processed_deltas": [1, 1, 1],
                "exact_replay": True, "restored": True, "new_target_contact": True,
                "network_interfaces": [name for _, name in socket.if_nameindex()],
                "proof_tier": "separate_stack_sample_udp_bounded",
                "limitations": ["cFS sample ci_lab/to_lab UDP applications only.",
                                "No TC transfer frame, SDLS, RF, or spacecraft hardware effect.",
                                "Same-host flight log and UDP telemetry are separate paths, not independent organizations."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        folder = context.output / "evidence"
        target = read(folder / "target.json")
        first, control = ((folder / name).read_bytes() for name in ("first_frame.bin", "control_frame.bin"))
        trial, recovery = (read(folder / f"{epoch}.sent.json") for epoch in ("trial", "recovery"))
        logs = [(folder / f"{epoch}.cfs.log").read_bytes() for epoch in ("trial", "recovery")]
        telemetry = [read(folder / f"{epoch}.telemetry.json")["packets"] for epoch in ("trial", "recovery")]
        packets = trial["packets"]
        capture_trial = _pcap_packets(folder / "trial.pcapng")
        capture_recovery = _pcap_packets(folder / "recovery.pcapng")
        checks = {
            "isolated_scope": sorted(result["network_interfaces"]) == ["lo"],
            "target_manifest": target["target_id"] == result["target_id"]
                and target["binary_sha256"] == result["build_sha256"],
            "cfs_ready": all(b"CI_LAB listening on UDP port: 1234" in log for log in logs),
            "setup_and_action_caps": [p["role"] for p in packets] ==
                ["telemetry_enable", "first_noop", "identical_replay", "new_sequence_control"]
                and [p["role"] for p in recovery["packets"]] == ["telemetry_enable"],
            "exact_replay_and_new_sequence": packets[1]["hex"] == packets[2]["hex"] == first.hex()
                and packets[3]["hex"] == control.hex() and first != control
                and first[0:2] == control[0:2] and first[2:4] != control[2:4],
            "frame_checksum": all(__import__("functools").reduce(lambda x, y: x ^ y, frame, 0) == 0xff
                                  for frame in (first, control)),
            "flight_log_counts": [log.count(NOOP_TEXT) for log in logs] == [3, 0],
            "separate_telemetry_counts": [sum(NOOP_TEXT in bytes.fromhex(p["hex"]) for p in epoch)
                                          for epoch in telemetry] == [3, 0],
            "raw_pcap_ingress": [data.hex() for port, data in capture_trial if port == str(PORT_CI)]
                == [p["hex"] for p in packets]
                and [data.hex() for port, data in capture_recovery if port == str(PORT_CI)]
                == [p["hex"] for p in recovery["packets"]],
            "raw_pcap_telemetry": [sum(NOOP_TEXT in data for port, data in epoch if port == str(PORT_TO))
                                   for epoch in (capture_trial, capture_recovery)] == [3, 0],
            "stage_counters": [x["log_noop_count"] for x in trial["checkpoints"]] == [0, 1, 2, 3]
                and [x["telemetry_noop_count"] for x in trial["checkpoints"]] == [0, 1, 2, 3]
                and recovery["checkpoints"][0]["log_noop_count"] == 0,
            "fresh_recovery_process": result["main"]["epoch"] == "trial" and result["recovery"]["epoch"] == "recovery"
                and result["main"]["runtime_epoch"] != result["recovery"]["runtime_epoch"]
                and result["recovery"]["sent_count"] == 1,
            "raw_hashes": all(sha(folder / f"{name}.cfs.log") == item["log_sha256"]
                              and sha(folder / f"{name}.pcapng") == item["pcap_sha256"]
                              and sha(folder / f"{name}.telemetry.json") == item["telemetry_sha256"]
                              for name, item in (("trial", result["main"]), ("recovery", result["recovery"]))),
            "result_bound": result["processed_deltas"] == [1, 1, 1]
                and result["exact_replay"] is True and result["restored"] is True,
        }
        return checks
