"""Read-only witnesses for the stock F Prime Ref event-filter experiment."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path


NOOP = "CdhCore.cmdDisp.CMD_NO_OP"
MARKER = "CdhCore.cmdDisp.CMD_NO_OP_STRING"
FILTER = "CdhCore.events.SET_ID_FILTER"
NOOP_EVENT = "CdhCore.cmdDisp.NoOpReceived"
MARKER_EVENT = "CdhCore.cmdDisp.NoOpStringReceived"
TARGET_ID = "16777223"
WRONG_ID = "268451841"
STAGES = [
    ("baseline_marker", MARKER, ["DM_BASELINE"]),
    ("baseline_noop", NOOP, []),
    ("wrong_filter_on", FILTER, [WRONG_ID, "ENABLED"]),
    ("negative_marker", MARKER, ["DM_NEGATIVE"]),
    ("negative_noop", NOOP, []),
    ("wrong_filter_off", FILTER, [WRONG_ID, "DISABLED"]),
    ("target_filter_on", FILTER, [TARGET_ID, "ENABLED"]),
    ("probe_marker", MARKER, ["DM_PROBE"]),
    ("probe_noop", NOOP, []),
    ("target_filter_off", FILTER, [TARGET_ID, "DISABLED"]),
    ("recovery_marker", MARKER, ["DM_RECOVERY"]),
    ("recovery_noop", NOOP, []),
]
TOKENS = ["DM_BASELINE", "DM_NEGATIVE", "DM_PROBE", "DM_RECOVERY"]


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def event_rows(path: Path) -> list[dict]:
    rows = []
    pattern = re.compile(r"^(\S+): (\S+) \((\d+)\) .*? : (.*)$")
    for line in path.read_text(encoding="utf-8").splitlines():
        match = pattern.fullmatch(line)
        if match is None:
            raise ValueError(f"unparsed F Prime GDS event: {line[:100]}")
        rows.append({"time": datetime.fromisoformat(match[1]), "name": match[2],
                     "id": int(match[3]), "message": match[4]})
    return rows


def channel_rows(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        value = json.loads(line)
        rows.append({"time": datetime.fromisoformat(value["time"]),
                     "name": value["name"], "id": value["id"],
                     "value": value["display_text"]})
    return rows


def _segment(lines: list[str], token: str, next_token: str | None) -> list[str]:
    start = [i for i, line in enumerate(lines) if token in line]
    if len(start) != 1:
        return []
    end = ([i for i, line in enumerate(lines) if next_token in line]
           if next_token else [len(lines)])
    if len(end) != 1 or end[0] <= start[0]:
        return []
    return lines[start[0]:end[0]]


def review(root: Path) -> dict[str, bool]:
    root = Path(root)
    evidence = root / "evidence" if (root / "evidence").exists() else root
    plan = read(root / "plan.json")
    timeline = read(evidence / "timeline.json")
    events = event_rows(evidence / "events.stdout")
    channels = channel_rows(evidence / "channels.stdout")
    gds_lines = (evidence / "events.stdout").read_text(encoding="utf-8").splitlines()
    flight_lines = (evidence / "Ref.log").read_text(encoding="utf-8").splitlines()
    gds_segments = [_segment(gds_lines, TOKENS[i], TOKENS[i + 1] if i < 3 else None)
                    for i in range(4)]
    flight_segments = [_segment(flight_lines, TOKENS[i], TOKENS[i + 1] if i < 3 else None)
                       for i in range(4)]
    noop_counts = [sum(NOOP_EVENT in line for line in part) for part in gds_segments]
    flight_counts = [sum(" NoOpReceived : " in line for line in part)
                     for part in flight_segments]
    dispatch_counts = [row for row in channels
                       if row["name"] == "CdhCore.cmdDisp.CommandsDispatched"
                       and row["id"] == 16777216 and type(row["value"]) is int]
    probe_start = next((row["time"] for row in events if "DM_PROBE" in row["message"]), None)
    probe_end = next((row["time"] for row in events
                      if row["name"] == "CdhCore.events.ID_FILTER_REMOVED"
                      and TARGET_ID in row["message"]), None)
    gds_log = (evidence / "gds.stdout.log").read_text(encoding="utf-8", errors="replace")
    checks = {
        "plan_scope": plan["source_commit"] == "1a83bb878be673f405d5de3c0cc5ed37b5fc3596"
            and plan["interfaces"] == ["lo"] and plan["event_id"] == int(TARGET_ID)
            and plan["wrong_event_id"] == int(WRONG_ID) and plan["max_commands"] == 12,
        "action_inventory": len(timeline) == len(STAGES)
            and [(r["stage"], r["command"], r["arguments"]) for r in timeline] == STAGES
            and all(r["status"] == 0 for r in timeline)
            and all(timeline[i]["monotonic_ns"] < timeline[i + 1]["monotonic_ns"]
                    for i in range(len(timeline) - 1)),
        "gds_started": "F prime is now running" in gds_log
            and "Traceback" not in gds_log,
        "event_stream": len(events) >= 25
            and all(events[i]["time"] <= events[i + 1]["time"]
                    for i in range(len(events) - 1)),
        "marker_continuity": all(part for part in gds_segments)
            and all(sum(MARKER_EVENT in line for line in part) == 1
                    for part in gds_segments),
        "positive_and_negative_controls": noop_counts[:2] == [1, 1]
            and any("ID 268451841 is filtered" in line for line in gds_lines)
            and any("ID filter ID 268451841 removed" in line for line in gds_lines),
        "selective_gap": noop_counts == [1, 1, 0, 1]
            and any("ID 16777223 is filtered" in line for line in gds_lines)
            and any("Opcode 0x1000000 completed" in line for line in gds_segments[2]),
        "flight_processing": flight_counts == [1, 1, 1, 1]
            and all("Opcode 0x1000000 completed" in "\n".join(part)
                    for part in flight_segments),
        "recovery": any("ID filter ID 16777223 removed" in line for line in gds_lines)
            and noop_counts[3] == flight_counts[3] == 1,
        "telemetry_processing": len(dispatch_counts) >= 10
            and dispatch_counts[0]["value"] <= 2
            and dispatch_counts[-1]["value"] >= 12
            and all(dispatch_counts[i]["value"] < dispatch_counts[i + 1]["value"]
                    for i in range(len(dispatch_counts) - 1))
            and probe_start is not None and probe_end is not None
            and any(probe_start < row["time"] < probe_end
                    for row in dispatch_counts),
        "raw_command_receipts": all((evidence / f"{name}.stdout").is_file()
            and (evidence / f"{name}.stderr").read_bytes() == b""
            for name, _, _ in STAGES),
    }
    return checks
