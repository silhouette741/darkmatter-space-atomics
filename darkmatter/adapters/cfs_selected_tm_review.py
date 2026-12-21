"""Read-only PCAP, collector and app-log review of cFS selected telemetry loss."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from darkmatter.adapters.pcapng_udp import read_udp


SAMPLE = b"SAMPLE: NOOP command"
NAMES = ["enable_primary", "baseline_hk", "baseline_noop",
         "malformed_remove", "control_noop", "remove_events",
         "suppressed_noop", "suppression_hk", "restore_events",
         "recovery_noop_1", "recovery_noop_2"]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seal(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def packet(mid: int, code: int, payload: bytes = b"") -> bytes:
    head = mid.to_bytes(2, "big") + b"\xc0\x00" + (len(payload) + 1).to_bytes(2, "big")
    check = 0xff
    for octet in head + bytes([code, 0]) + payload:
        check ^= octet
    return head + bytes([code, check]) + payload


def malformed(frame: bytes) -> bytes:
    result = bytearray(frame)
    result[5] += 1
    result[7] = 0xff
    for octet in result[:7] + result[8:]:
        result[7] ^= octet
    return bytes(result)


def frame_inventory() -> list[bytes]:
    primary = packet(0x1880, 6, b"127.0.0.1\x00".ljust(16, b"\x00"))
    noop = packet(0x1882, 0)
    hk = packet(0x1881, 0)
    remove = packet(0x1880, 4, struct.pack("<I", 0x0808))
    add = packet(0x1880, 2, struct.pack("<IBBBx", 0x0808, 0, 0, 16))
    return [primary, hk, noop, malformed(remove), noop, remove,
            noop, hk, add, noop, noop]


def count_until(rows: list[dict], cutoff: int) -> dict:
    frames = [bytes.fromhex(row["hex"]) for row in rows
              if row["received_at_monotonic_ns"] <= cutoff]
    return {"collector_packet_count": len(frames),
            "collector_sample_noops": sum(SAMPLE in raw for raw in frames),
            "collector_to_hk_packets": sum(raw[:2] == b"\x08\x80" for raw in frames)}


def review(root: Path) -> dict[str, bool]:
    root = Path(root)
    plan = load(root / "plan.json")
    evidence = root / "evidence"
    manifest_path = evidence / "capture-manifest.json"
    result_path = evidence / "run-result.json"
    manifest = load(manifest_path)
    result = load(result_path)
    manifest_seal = manifest.pop("report_seal", None)
    result_seal = result.pop("report_seal", None)
    collector_path = evidence / "collector.json"
    collector = load(collector_path)
    log_path = evidence / "cfs.log"
    log = log_path.read_bytes()
    pcap = evidence / "ingress.pcapng"
    pcap_rows = []
    for row in read_udp(pcap):
        if row["source"] != "127.0.0.1" or row["destination"] != "127.0.0.1":
            raise ValueError("non-loopback packet in cFS evidence")
        if row["destination_port"] != 1234:
            raise ValueError("unexpected destination in selected telemetry ingress capture")
        raw = row["payload"]
        pcap_rows.append({"epoch_seconds": row["epoch_seconds"],
                          "hex": raw.hex(), "sha256": hashlib.sha256(raw).hexdigest()})
    sent = result["sent"]
    sent_by_name = {row["name"]: row for row in sent}
    frames = [bytes.fromhex(row["hex"]) for row in collector]
    sample_rows = [row for row, raw in zip(collector, frames, strict=True) if SAMPLE in raw]
    hk_rows = [row for row, raw in zip(collector, frames, strict=True) if raw[:2] == b"\x08\x80"]
    removed = sent_by_name["remove_events"]["sent_at_monotonic_ns"]
    restored = sent_by_name["restore_events"]["sent_at_monotonic_ns"]
    log_sequence = []
    for line in log.splitlines():
        if b"TO telemetry output enabled for IP 127.0.0.1" in line:
            log_sequence.append("enable")
        elif SAMPLE in line:
            log_sequence.append("sample_noop")
        elif b"TO RemovePkt 0x808" in line:
            log_sequence.append("remove_events")
        elif b"TO AddPkt 0x808" in line:
            log_sequence.append("restore_events")
    snapshots = result["snapshots"]
    checks = {
        "manifest_seal": isinstance(manifest_seal, dict)
            and manifest_seal.get("sha256") == seal(manifest),
        "result_seal": isinstance(result_seal, dict)
            and result_seal.get("sha256") == seal(result),
        "plan_and_runner_pins": manifest["plan_sha256"] == result["plan_sha256"]
            == sha(root / "plan.json") and plan["runner_sha256"] == result["runner_sha256"]
            == sha(Path(__file__).with_name("cfs_selected_tm_trial.py"))
            and plan["capture_wrapper_sha256"]
            == sha(Path(__file__).with_name("cfs_selected_tm_capture.py")),
        "source_and_binary_pins": result["source_commit"] == plan["source_commit"]
            == "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
            and result["to_lab_commit"] == plan["to_lab_commit"]
            == "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"
            and result["cpu1_sha256"] == plan["cpu1_sha256"],
        "capture_artifact_hashes": manifest["trial_result_sha256"] == sha(result_path)
            and manifest["pcap_sha256"] == sha(pcap)
            and manifest["ingress_packets_sha256"] == sha(evidence / "ingress-packets.json")
            and manifest["capture_stderr_sha256"] == sha(evidence / "capture.stderr.txt"),
        "raw_log_and_collector_hashes": result["log_sha256"] == sha(log_path)
            and result["collector_sha256"] == sha(collector_path),
        "loopback_boundary": result["network_interfaces"] == manifest["network_interfaces"]
            == ["lo"] and manifest["capture_interface"] == plan["capture_interface"]
            == "lo" and manifest["capture_filter"] == plan["capture_filter"]
            == "udp dst port 1234",
        "pcap_matches_export": pcap_rows == load(evidence / "ingress-packets.json"),
        "pcap_matches_sent_bytes": [row["hex"] for row in pcap_rows]
            == [row["hex"] for row in sent],
        "bounded_action_inventory": len(sent) == len(pcap_rows)
            == manifest["packet_rows"] == plan["action_cap"] == 11
            and [row["name"] for row in sent] == NAMES
            and result["elapsed_seconds"] <= plan["total_timeout_seconds"],
        "independent_command_rebuild": [bytes.fromhex(row["hex"]) for row in sent]
            == frame_inventory() and all(
                hashlib.sha256(bytes.fromhex(row["hex"])).hexdigest() == row["sha256"]
                for row in sent),
        "collector_packet_bytes": all(row["peer"][0] == "127.0.0.1"
            and row["bytes"] == len(raw)
            and row["sha256"] == hashlib.sha256(raw).hexdigest()
            for row, raw in zip(collector, frames, strict=True)),
        "raw_log_order": log_sequence == ["enable", "sample_noop", "sample_noop",
            "remove_events", "sample_noop", "restore_events", "sample_noop", "sample_noop"],
        "selected_event_gap": len(sample_rows) == 4
            and sum(row["received_at_monotonic_ns"] < removed for row in sample_rows) == 2
            and sum(removed <= row["received_at_monotonic_ns"] < restored
                    for row in sample_rows) == 0
            and sum(row["received_at_monotonic_ns"] >= restored for row in sample_rows) == 2,
        "health_during_gap": len(hk_rows) == 2
            and sum(row["received_at_monotonic_ns"] < removed for row in hk_rows) == 1
            and sum(removed <= row["received_at_monotonic_ns"] < restored
                    for row in hk_rows) == 1,
        "snapshot_order_and_counts": [row["name"] for row in snapshots] == NAMES
            and all(row["process_alive"] is True
                    and all(row["counts"][key] == value for key, value in
                            count_until(collector, row["observed_at_monotonic_ns"]).items())
                    for row in snapshots),
        "final_counts": result["final_counts"]["app_sample_noops"] == 5
            and result["final_counts"]["collector_sample_noops"] == 4
            and result["final_counts"]["collector_to_hk_packets"] == 2
            and result["final_counts"]["collector_packet_count"] == len(collector),
        "trial_verdict": result["verdict"]
            == "SELECTED_TM_SUPPRESSION_AND_RECOVERY_OBSERVED"
            and manifest["trial_returncode"] == 0,
    }
    return checks
