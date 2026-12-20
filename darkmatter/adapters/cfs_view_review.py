#!/usr/bin/env python3
"""Read-only raw-record checks for the bounded cFS sample UDP view trial."""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

from darkmatter.adapters.cfs_evs import NOOP_TEXT, decode_evs


def packet(mid, code, payload=b""):
    header = mid.to_bytes(2, "big") + b"\xc0\x00"
    header += (len(payload) + 1).to_bytes(2, "big")
    checksum = 0xff
    for byte in header + bytes([code, 0]) + payload:
        checksum ^= byte
    return header + bytes([code, checksum]) + payload


def retarget(address):
    return packet(0x1880, 6, address.encode("ascii") + b"\x00" * (16 - len(address)))


def bad_length(frame):
    changed = bytearray(frame)
    changed[5] += 1
    changed[7] = 0xff
    for byte in changed[:7] + changed[8:]:
        changed[7] ^= byte
    return bytes(changed)


EXPECTED_NAMES = {"plan.json", "registration.json", "cfs.log", "primary.json",
                  "alternate.json", "summary.json"}
STAGES = ("enable_primary", "baseline_noop", "malformed_retarget", "control_noop",
          "retarget_alternate", "diverted_noop", "restore_primary",
          "recovery_noop_1", "recovery_noop_2")
EXPECTED = {"enable_primary": (0, 0, 0), "baseline_noop": (1, 1, 0),
            "malformed_retarget": (1, 1, 0), "control_noop": (2, 2, 0),
            "retarget_alternate": (2, 2, 0), "diverted_noop": (3, 2, 1),
            "restore_primary": (3, 2, 1), "recovery_noop_1": (4, 3, 1),
            "recovery_noop_2": (5, 4, 1)}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fail(message):
    raise ValueError(message)


def load_json(data, name):
    try:
        return json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{name} is not JSON") from exc


def _utc(value):
    if not isinstance(value, str):
        fail("UTC timestamp required")
    try:
        at = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("invalid UTC timestamp") from exc
    if at.tzinfo is None or at.utcoffset() != timedelta():
        fail("UTC timestamp required")
    return at


def review(root, manifest_sha256):
    if not re.fullmatch(r"[0-9a-f]{64}", manifest_sha256):
        fail("external manifest SHA256 required")
    root = Path(root).absolute()
    if not root.is_dir() or root.is_symlink() or root.is_junction():
        fail("ordinary evidence directory required")
    for path in (root, *root.parents):
        if path.is_symlink() or path.is_junction():
            fail("linked evidence ancestor")
    manifest_path = root / "evidence-manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        fail("ordinary manifest required")
    manifest_bytes = manifest_path.read_bytes()
    if sha(manifest_bytes) != manifest_sha256:
        fail("external manifest SHA256 differs")
    manifest = load_json(manifest_bytes, "manifest")
    if (not isinstance(manifest, dict) or manifest.get("schema") != 1
            or manifest.get("kind") != "cfs_view_diversion_evidence"
            or not isinstance(manifest.get("files"), list)):
        fail("manifest schema differs")
    files = {}
    for entry in manifest["files"]:
        if (not isinstance(entry, dict) or set(entry) != {"name", "bytes", "sha256"}
                or entry["name"] not in EXPECTED_NAMES or entry["name"] in files
                or type(entry["bytes"]) is not int or entry["bytes"] < 0
                or not isinstance(entry["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            fail("manifest inventory differs")
        path = root / entry["name"]
        if not path.is_file() or path.is_symlink() or path.is_junction():
            fail("missing or linked evidence file")
        data = path.read_bytes()
        if len(data) != entry["bytes"] or sha(data) != entry["sha256"]:
            fail("evidence file hash differs")
        files[entry["name"]] = data
    if set(files) != EXPECTED_NAMES or {p.name for p in root.iterdir()} != EXPECTED_NAMES | {manifest_path.name}:
        fail("missing or unlisted evidence file")
    plan = load_json(files["plan.json"], "plan")
    registration = load_json(files["registration.json"], "registration")
    summary = load_json(files["summary.json"], "summary")
    primary = load_json(files["primary.json"], "primary")
    alternate = load_json(files["alternate.json"], "alternate")
    if (plan.get("schema") != 1 or plan.get("kind") != "cfs_view_diversion_plan"
            or plan.get("action_cap") != 9 or plan.get("source_root_commit") != "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
            or plan.get("to_lab_commit") != "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"
            or not re.fullmatch(r"[0-9a-f]{64}", str(plan.get("binary_sha256", "")))
            or registration.get("plan_sha256") != sha(files["plan.json"])
            or registration.get("binary_sha256") != plan["binary_sha256"]
            or registration.get("collector_bindings") != ["127.0.0.1:2234", "127.0.0.2:2234"]
            or summary.get("plan_sha256") != sha(files["plan.json"])
            or summary.get("kind") != "cfs_view_diversion_trial"):
        fail("plan, registration, or summary binding differs")
    expected_frames = (retarget("127.0.0.1"), packet(0x1882, 0),
                       bad_length(retarget("127.0.0.2")), packet(0x1882, 0),
                       retarget("127.0.0.2"), packet(0x1882, 0),
                       retarget("127.0.0.1"), packet(0x1882, 0), packet(0x1882, 0))
    if (not isinstance(plan.get("stages"), list) or not isinstance(summary.get("sent"), list)
            or len(plan["stages"]) != 9 or len(summary["sent"]) != 9):
        fail("nine predeclared actions required")
    for name, frame, stage, sent in zip(STAGES, expected_frames, plan["stages"], summary["sent"], strict=True):
        if (stage != {"name": name, "frame_sha256": sha(frame)}
                or sent.get("name") != name or sent.get("hex") != frame.hex()
                or sent.get("sha256") != sha(frame)):
            fail(f"action {name} differs from plan or expected bytes")
    sent_times = [_utc(item["sent_utc"]) for item in summary["sent"]]
    if (sent_times != sorted(sent_times) or len(set(sent_times)) != 9
            or _utc(plan["created_utc"]) > _utc(registration["registered_utc"])
            or _utc(registration["registered_utc"]) > sent_times[0]):
        fail("plan, registration, and actions are not time-ordered")
    if not isinstance(primary, list) or not isinstance(alternate, list):
        fail("raw UDP collector lists required")
    if len(primary) != 9 or len(alternate) != 2:
        fail("raw cFS EVS collector packet count differs")
    parsed = []
    peer = None
    for role, source in (("primary", primary), ("alternate", alternate)):
        for item in source:
            if not isinstance(item, dict) or not isinstance(item.get("hex"), str):
                fail("raw UDP item malformed")
            try:
                raw = bytes.fromhex(item["hex"])
                at = _utc(item["received_utc"])
            except (ValueError, KeyError) as exc:
                raise ValueError("raw UDP bytes or clock malformed") from exc
            if item.get("bytes") != len(raw) or item.get("sha256") != sha(raw):
                fail("raw UDP item digest differs")
            sender = item.get("peer")
            if (not isinstance(sender, list) or len(sender) != 2 or sender[0] != "127.0.0.1"
                    or type(sender[1]) is not int or not 1 <= sender[1] <= 65535):
                fail("raw UDP source socket is not the pinned loopback sender")
            if peer is None:
                peer = sender
            elif sender != peer:
                fail("raw UDP source socket changed across collectors")
            sequence, app, message = decode_evs(raw)
            parsed.append((at, sequence, role, app, message))
    ordered = sorted(parsed, key=lambda row: row[0])
    if (len({row[0] for row in ordered}) != len(ordered)
            or any((left[1] + 1) % 0x4000 != right[1]
                   for left, right in zip(ordered, ordered[1:]))):
        fail("cFS EVS sequence is not continuous across collectors")
    def matching(role, app, prefix):
        return [row for row in parsed if row[2] == role and row[3] == app and row[4].startswith(prefix)]
    if (len(matching("primary", b"TO_LAB", b"TO telemetry output enabled for IP 127.0.0.1")) != 2
            or len(matching("alternate", b"TO_LAB", b"TO telemetry output enabled for IP 127.0.0.2")) != 1):
        fail("destination events do not match the two raw collector streams")
    if files["cfs.log"].count(NOOP_TEXT) != 5:
        fail("sample app did not log five no-op executions")
    markers = (b"TO telemetry output enabled for IP 127.0.0.1", NOOP_TEXT,
               NOOP_TEXT, b"TO telemetry output enabled for IP 127.0.0.2",
               NOOP_TEXT, b"TO telemetry output enabled for IP 127.0.0.1",
               NOOP_TEXT, NOOP_TEXT)
    cursor = 0
    for marker in markers:
        position = files["cfs.log"].find(marker, cursor)
        if position < 0:
            fail("cFS destination and app event order differs")
        cursor = position + len(marker)
    if (files["cfs.log"].count(b"TO telemetry output enabled for IP 127.0.0.1") != 2
            or files["cfs.log"].count(b"TO telemetry output enabled for IP 127.0.0.2") != 1):
        fail("cFS destination event count differs")
    if (len(matching("primary", b"SAMPLE_APP", NOOP_TEXT)) != 4
            or len(matching("alternate", b"SAMPLE_APP", NOOP_TEXT)) != 1):
        fail("collector no-op events differ")
    snapshots = summary.get("snapshots")
    if not isinstance(snapshots, list) or len(snapshots) != 9:
        fail("complete stage observations required")
    for index, (name, snapshot) in enumerate(zip(STAGES, snapshots, strict=True)):
        if snapshot.get("name") != name or snapshot.get("process_alive") is not True:
            fail("stage or process health differs")
        wanted = EXPECTED[name]
        if tuple(snapshot.get("counts", {}).get(k) for k in ("app_noop", "primary_noop", "alternate_noop")) != wanted:
            fail(f"stage {name} count differs")
        at = _utc(snapshot["observed_utc"])
        if at < sent_times[index] or (index < 8 and at > sent_times[index + 1]):
            fail(f"stage {name} observation time differs")
        primary_by_time = sum(row[0] <= at and row[2] == "primary" and row[3] == b"SAMPLE_APP"
                              and row[4].startswith(NOOP_TEXT) for row in parsed)
        alternate_by_time = sum(row[0] <= at and row[2] == "alternate" and row[3] == b"SAMPLE_APP"
                                and row[4].startswith(NOOP_TEXT) for row in parsed)
        if (primary_by_time, alternate_by_time) != wanted[1:]:
            fail(f"stage {name} not supported by raw collector timing")
    if summary.get("final_counts") != {"app_noop": 5, "primary_noop": 4, "alternate_noop": 1}:
        fail("final counts differ")
    primary_noops = sorted(matching("primary", b"SAMPLE_APP", NOOP_TEXT), key=lambda row: row[0])
    restored = primary_noops[-2:]
    if any(row[0] <= sent_times[6] for row in restored):
        fail("restored collector events do not follow the restore action")
    return {"schema": 1, "kind": "cfs_view_diversion_review",
            "status": "verified_bounded_sample_udp_diversion",
            "manifest_sha256": manifest_sha256,
            "app_noop": 5, "primary_noop": 4, "alternate_noop": 1,
            "evs_packets": len(parsed), "continuous_evs_sequence_across_collectors": True,
            "source_socket": peer,
            "evs_sequence_first": ordered[0][1], "evs_sequence_last": ordered[-1][1],
            "recovery_observation": {
                "first_primary_noop_after_restore_ms": round((restored[0][0] - sent_times[6]).total_seconds() * 1000, 3),
                "second_primary_noop_after_restore_ms": round((restored[1][0] - sent_times[6]).total_seconds() * 1000, 3),
                "includes_predeclared_harness_pacing": True,
            },
            "recovery": "two consecutive sample no-ops returned to original collector",
            "sparta_mapping": {"analogies": ["DE-0002", "DE-0003.06"],
                               "additional_flatsat_coverage_credit": 0},
            "scope": "cFS sample ci_lab/to_lab UDP only; no FlatSat SPARTA credit",
            "limitations": ["No RF, TC transfer frame, SDLS, spacecraft, or operator consequence was measured.",
                            "Same-host collector clocks and local digest pin do not establish external custody.",
                            "The sample service's destination command is an intended lab capability; unauthorized access was not tested."]}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence-dir", type=Path, required=True)
    ap.add_argument("--manifest-sha256", required=True)
    args = ap.parse_args(argv)
    try:
        result = review(args.evidence_dir, args.manifest_sha256)
    except (ValueError, OSError, TypeError, KeyError) as exc:
        print(f"cFS view review failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
