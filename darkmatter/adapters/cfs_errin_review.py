"""Read-only byte and event review for the bounded cFS sample-input trial."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

from darkmatter.adapters.cfs_evs import NOOP_TEXT, decode_evs


EXPECTED = {"baseline": 0, "valid_noop": 1, "bad_checksum": 1,
            "bad_length": 0, "identical_replay": 2, "recovery_baseline": 0}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def packet(mid: int, code: int, payload: bytes = b"") -> bytes:
    head = mid.to_bytes(2, "big") + b"\xc0\x00" + (len(payload) + 1).to_bytes(2, "big")
    check = 0xff
    for octet in head + bytes([code, 0]) + payload:
        check ^= octet
    return head + bytes([code, check]) + payload


def expected_inputs() -> dict[str, list[tuple[str, bytes]]]:
    valid = packet(0x1882, 0)
    bad_check = valid[:7] + bytes([valid[7] ^ 1])
    bad_len = bytearray(valid[:4] + b"\x00\x02" + valid[6:])
    bad_len[7] = 0xff
    for octet in bad_len[:7]:
        bad_len[7] ^= octet
    enable = packet(0x1880, 6, b"127.0.0.1\x00".ljust(16, b"\x00"))
    return {
        "baseline": [("telemetry_enable", enable)],
        "valid_noop": [("telemetry_enable", enable), ("sample_noop", valid)],
        "bad_checksum": [("telemetry_enable", enable), ("bad_checksum", bad_check)],
        "bad_length": [("telemetry_enable", enable), ("bad_length", bytes(bad_len))],
        "identical_replay": [("telemetry_enable", enable), ("first", valid), ("repeat", valid)],
        "recovery_baseline": [("telemetry_enable", enable)],
    }


def review(root: Path) -> dict[str, bool]:
    root = Path(root)
    summary = json.loads((root / "trial-summary.json").read_text(encoding="utf-8"))
    plan_raw = (root / "sealed-plan.json").read_bytes()
    plan = json.loads(plan_raw)
    registration = json.loads((root / "registration.json").read_text(encoding="utf-8"))
    rules = json.loads((root / "rules.json").read_text(encoding="utf-8"))
    source_contract = json.loads((root / "source-contract.json").read_text(encoding="utf-8"))
    cases = summary["cases"]
    names = [item["name"] for item in cases]
    planned = [item["name"] for item in plan["cases"]]
    frames = expected_inputs()
    checks = {
        "case_inventory": (len(cases) == 6 and set(names) == set(EXPECTED)
                           and names == planned and names[-1] == "recovery_baseline"),
        "loopback_scope": summary["interfaces"] == ["lo"]
                          and registration["scope"].startswith("loopback-only"),
        "build_pin": summary["binary_sha256"] == plan["binary_sha256"] == registration["binary_sha256"],
        "plan_pin": summary["sealed_plan_sha256"] == registration["sealed_plan_file_sha256"]
                    == digest(plan_raw),
        "detector_binding": (registration["rules_sha256"] == digest(canonical(rules))
                             and registration["source_contract_sha256"] == digest(canonical(source_contract))
                             and source_contract["rules_sha256"] == digest(canonical(rules))
                             and rules["rules"][0]["rule_id"] == "repeat_sample_noop_telemetry"),
        "action_cap": sum(len(item["sent"]) - 1 for item in cases) == 5,
        "fresh_epochs": len({item["runtime_epoch"] for item in cases}) == 6,
    }
    for item, planned_case in zip(cases, plan["cases"], strict=True):
        name = item["name"]
        sent = item["sent"]
        expected = frames[name]
        checks[f"{name}.input_bytes"] = (
            [(row["role"], row["hex"]) for row in sent]
            == [(role, raw.hex()) for role, raw in expected]
            and all(row["sha256"] == digest(bytes.fromhex(row["hex"])) for row in sent)
            and planned_case["command_hashes"] == [digest(raw) for _, raw in expected[1:]])
        log_path = root / item["log"]
        log = log_path.read_bytes()
        checks[f"{name}.app_log"] = (item["log"] == f"{name}.cfs.log"
            and item["log_sha256"] == digest(log)
            and b"CI_LAB listening on UDP port: 1234" in log
            and log.count(NOOP_TEXT) == item["event_noop_count"] == EXPECTED[name])
        rows = json.loads((root / item["telemetry_capture"]).read_text(encoding="utf-8"))
        decoded = []
        packet_valid = True
        for row in rows:
            try:
                raw = bytes.fromhex(row["hex"])
                sequence, app, message = decode_evs(raw)
                packet_valid &= (row["length"] == len(raw) and row["sha256"] == digest(raw)
                                 and row["source"][0] == "127.0.0.1"
                                 and row["sample_noop_text"] == (NOOP_TEXT in raw))
                decoded.append((sequence, app, message))
            except (ValueError, KeyError, TypeError):
                packet_valid = False
        noops = sum(app == b"SAMPLE_APP" and message.startswith(NOOP_TEXT)
                    for _, app, message in decoded)
        continuity = all((left[0] + 1) % 0x4000 == right[0]
                         for left, right in zip(decoded, decoded[1:]))
        checks[f"{name}.telemetry"] = (packet_valid and continuity
            and item["telemetry_capture"] == f"{name}.telemetry.json"
            and len(rows) == item["telemetry_packet_count"]
            and noops == item["telemetry_noop_packet_count"] == EXPECTED[name])
        times = [datetime.fromisoformat(item[key]) for key in
                 ("case_started_utc", "collector_started_utc", "collector_ended_utc", "case_ended_utc")]
        checks[f"{name}.timeline"] = times == sorted(times) and item["process_exit"] is not None
    checks["malformed_length_rejection"] = b"length mismatch" in (root / "bad_length.cfs.log").read_bytes()
    checks["checksum_mutation_observed"] = (checks["bad_checksum.app_log"]
        and checks["bad_checksum.telemetry"] and checks["bad_length.app_log"])
    checks["recovery_baseline"] = (checks["recovery_baseline.app_log"]
        and checks["recovery_baseline.telemetry"])
    return checks
