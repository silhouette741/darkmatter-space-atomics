"""Read-only PCAP, downlink, and housekeeping review of cFS event filtering."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from darkmatter.adapters.pcapng_udp import read_udp


SOURCE_COMMIT = "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
TO_LAB_COMMIT = "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"
EVENT = b"SAMPLE: NOOP command"
NAMES = ["enable_primary", "baseline_noop", "add_wrong_filter", "control_noop",
         "delete_wrong_filter", "add_selected_filter", "primer_noop",
         "suppressed_noop", "suppression_hk", "delete_selected_filter",
         "recovery_noop", "recovery_hk"]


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


def filter_payload(event_id: int, mask: int | None = None) -> bytes:
    app = b"SAMPLE_APP\x00".ljust(20, b"\x00")
    return app + struct.pack("<H", event_id) + (struct.pack("<H", mask) if mask is not None else b"")


def expected_frames() -> list[bytes]:
    noop = packet(0x1882, 0)
    return [packet(0x1880, 6, b"127.0.0.1\x00".ljust(16, b"\x00")),
            noop, packet(0x1801, 15, filter_payload(99, 0xffff)), noop,
            packet(0x1801, 16, filter_payload(99)),
            packet(0x1801, 15, filter_payload(3, 0xffff)), noop, noop,
            packet(0x1883, 0), packet(0x1801, 16, filter_payload(3)), noop,
            packet(0x1883, 0)]


def counts(rows: list[dict], cutoff: int | None = None) -> dict:
    frames = [bytes.fromhex(row["hex"]) for row in rows
              if cutoff is None or row["monotonic_ns"] <= cutoff]
    sample = [raw for raw in frames if raw[:2] == b"\x08\x83"]
    evs = [raw for raw in frames if raw[:2] == b"\x08\x01"]
    return {"sample_events": sum(raw[:2] == b"\x08\x08" and EVENT in raw for raw in frames),
            "sample_hk_packets": len(sample), "sample_hk_hex": [raw.hex() for raw in sample],
            "sample_hk_command_counter": sample[-1][16] if sample else None,
            "evs_hk_packets": len(evs),
            "evs_hk_command_counter": evs[-1][16] if evs else None,
            "evs_hk_error_counter": evs[-1][17] if evs else None,
            "total_packets": len(frames)}


def review(root: Path) -> dict[str, bool]:
    root = Path(root)
    evidence = root / "evidence"
    plan = load(root / "plan.json")
    manifest = load(evidence / "capture-manifest.json")
    result = load(evidence / "run-result.json")
    manifest_seal = manifest.pop("report_seal", None)
    result_seal = result.pop("report_seal", None)
    collector = load(evidence / "collector.json")
    snapshots = result["snapshots"]
    sent = result["sent"]
    sent_frames = [bytes.fromhex(row["hex"]) for row in sent]
    expected = expected_frames()
    ingress = load(evidence / "ingress-packets.json")
    pcap_rows = []
    for row in read_udp(evidence / "ingress.pcapng"):
        if (row["source"], row["destination"], row["destination_port"]) != (
                "127.0.0.1", "127.0.0.1", 1234):
            raise ValueError("non-loopback or unexpected cFS ingress in capture")
        raw = row["payload"]
        pcap_rows.append({"epoch_seconds": row["epoch_seconds"], "hex": raw.hex(),
                          "sha256": hashlib.sha256(raw).hexdigest()})
    log = (evidence / "cfs.log").read_bytes()
    sample_lines = [line for line in log.splitlines() if EVENT in line]
    snap = {row["name"]: row for row in snapshots}
    event_counts = [row["counts"]["sample_events"] for row in snapshots]
    c = counts(collector)
    checks = {
        "manifest_seal": isinstance(manifest_seal, dict)
            and manifest_seal.get("sha256") == seal(manifest),
        "result_seal": isinstance(result_seal, dict)
            and result_seal.get("sha256") == seal(result),
        "plan_and_runner_pins": manifest["plan_sha256"] == result["plan_sha256"]
            == sha(root / "plan.json")
            and plan["runner_sha256"] == result["runner_sha256"]
            == sha(Path(__file__).with_name("cfs_event_trial.py"))
            and plan["capture_wrapper_sha256"]
            == sha(Path(__file__).with_name("cfs_event_capture.py")),
        "source_and_binary_pins": result["source_commit"] == plan["source_commit"] == SOURCE_COMMIT
            and result["to_lab_commit"] == plan["to_lab_commit"] == TO_LAB_COMMIT
            and result["cpu1_sha256"] == plan["cpu1_sha256"],
        "artifact_hashes": manifest["trial_result_sha256"] == sha(evidence / "run-result.json")
            and manifest["pcap_sha256"] == sha(evidence / "ingress.pcapng")
            and manifest["ingress_packets_sha256"] == sha(evidence / "ingress-packets.json")
            and manifest["capture_stderr_sha256"] == sha(evidence / "capture.stderr.txt")
            and result["log_sha256"] == sha(evidence / "cfs.log")
            and result["collector_sha256"] == sha(evidence / "collector.json"),
        "loopback_boundary": result["network_interfaces"] == manifest["network_interfaces"] == ["lo"]
            and manifest["capture_interface"] == plan["capture_interface"] == "lo"
            and manifest["capture_filter"] == plan["capture_filter"] == "udp dst port 1234",
        "capture_matches_export": pcap_rows == ingress,
        "capture_matches_sent": [row["hex"] for row in ingress] == [row["hex"] for row in sent],
        "action_inventory": len(sent) == len(ingress) == manifest["packet_rows"]
            == plan["action_cap"] == result["action_cap"] == 12
            and [row["name"] for row in sent] == NAMES
            and sent_frames == expected
            and all(row["sha256"] == hashlib.sha256(raw).hexdigest()
                    for row, raw in zip(sent, sent_frames, strict=True))
            and all(sent[i]["monotonic_ns"] < sent[i + 1]["monotonic_ns"]
                    for i in range(len(sent) - 1))
            and result["elapsed_seconds"] <= plan["wall_time_cap_seconds"],
        "downlink_packet_bytes": all(row["peer"][0] == "127.0.0.1"
            and row["bytes"] == len(bytes.fromhex(row["hex"]))
            and row["sha256"] == hashlib.sha256(bytes.fromhex(row["hex"])).hexdigest()
            for row in collector)
            and all(collector[i]["monotonic_ns"] <= collector[i + 1]["monotonic_ns"]
                    for i in range(len(collector) - 1)),
        "snapshot_recalculation": [row["name"] for row in snapshots] == NAMES
            and all(row["alive"] is True and row["counts"] == counts(collector, row["monotonic_ns"])
                    for row in snapshots)
            and result["final"] == c,
        "positive_and_negative_controls": event_counts[:4] == [0, 1, 1, 2]
            and len(sample_lines) == 4
            and 0 <= log.find(b"TO telemetry output enabled for IP 127.0.0.1")
            < log.find(EVENT),
        "selected_event_gap": event_counts == [0, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4]
            and snap["suppressed_noop"]["monotonic_ns"]
            - next(row["monotonic_ns"] for row in sent if row["name"] == "suppressed_noop")
            > 700_000_000
            and snap["suppression_hk"]["counts"]["sample_hk_command_counter"] == 4
            and snap["suppression_hk"]["counts"]["sample_events"] == 3
            and snap["suppression_hk"]["log_sample_events"] == 3,
        "recovery": snap["recovery_noop"]["counts"]["sample_events"] == 4
            and snap["recovery_hk"]["counts"]["sample_hk_command_counter"] == 5
            and snap["recovery_hk"]["counts"]["sample_events"] == 4
            and c["sample_hk_command_counter"] == 5,
        "evs_command_health": c["evs_hk_command_counter"] == 4
            and c["evs_hk_error_counter"] == 0,
        "verdict": result["verdict"] == "SELECTED_EVENT_FILTER_AND_RECOVERY_OBSERVED"
            and manifest["trial_returncode"] == result["process_exit"] == 0,
    }
    return checks
