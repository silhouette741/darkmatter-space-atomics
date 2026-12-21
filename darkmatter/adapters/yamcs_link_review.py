"""Read-only review of the pinned Yamcs sample telemetry-link trial."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


STAGES = [
    ("baseline1", "GET", "/api/links/simulator/tm_realtime", 200),
    ("baseline2", "GET", "/api/links/simulator/tm_realtime", 200),
    ("other_before", "GET", "/api/links/simulator/tm2_realtime", 200),
    ("invalid_disable", "POST", "/api/links/simulator/no-such-link:disable", 404),
    ("after_invalid", "GET", "/api/links/simulator/tm_realtime", 200),
    ("disable", "POST", "/api/links/simulator/tm_realtime:disable", 200),
    ("disabled", "GET", "/api/links/simulator/tm_realtime", 200),
    ("other_during", "GET", "/api/links/simulator/tm2_realtime", 200),
    ("enable", "POST", "/api/links/simulator/tm_realtime:enable", 200),
    ("recovery", "GET", "/api/links/simulator/tm_realtime", 200),
]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def count(value: dict) -> int:
    return int(value["dataInCount"])


def review(root: Path) -> dict[str, bool]:
    root = Path(root)
    plan = read(root / "plan.json")
    evidence = root / "evidence"
    timeline = read(evidence / "timeline.json")
    summary = read(evidence / "trial-summary.json")
    stages = timeline["stages"]
    responses = {name: read(evidence / "responses" / f"{name}.json")
                 for name, _, _, _ in STAGES}
    primary = {name: responses[name] for name in (
        "baseline1", "baseline2", "after_invalid", "disable", "disabled",
        "enable", "recovery")}
    secondary = {name: responses[name] for name in ("other_before", "other_during")}
    log = (evidence / "server.log").read_text(encoding="utf-8", errors="replace")
    names = [name for name, _, _, _ in STAGES]
    checks = {
        "plan_contract": (plan["schema"] == 1
            and plan["source_commit"] == "7ef44eb27391c97aa14b963bff4e7bb36a9b64e6"
            and plan["max_post_actions"] == 3
            and plan["stage_names"] == names
            and plan["wall_time_cap_seconds"] == 150),
        "target_pin": (summary["source_commit"] == plan["source_commit"]
            and summary["artifacts_sha256"] == plan["artifacts_sha256"]
            == read(root / "target-input.json")["artifacts_sha256"]),
        "loopback_scope": summary["network_interfaces"] == ["lo"]
            and plan["endpoint"] == "http://127.0.0.1:8090",
        "action_inventory": len(stages) == len(STAGES)
            and [(row["name"], row["method"], row["path"], row["status"])
                 for row in stages] == STAGES
            and sum(row["method"] == "POST" for row in stages) == 3,
        "raw_response_hashes": all(
            row["body_sha256"] == sha(evidence / "responses" / f"{row['name']}.json")
            for row in stages),
        "observation_order": all(stages[i]["monotonic_ns"] < stages[i + 1]["monotonic_ns"]
                                  for i in range(len(stages) - 1)),
        "baseline_ingress": all(v["name"] == "tm_realtime"
            and v["status"] == "OK" and v["disabled"] is False
            for v in (primary["baseline1"], primary["baseline2"]))
            and count(primary["baseline1"]) >= 3
            and count(primary["baseline2"]) > count(primary["baseline1"]),
        "negative_control": responses["invalid_disable"].get("code") == 404
            and primary["after_invalid"]["status"] == "OK"
            and primary["after_invalid"]["disabled"] is False
            and count(primary["after_invalid"]) > count(primary["baseline2"]),
        "selected_link_interruption": primary["disable"]["status"] == "DISABLED"
            and primary["disable"]["disabled"] is True
            and primary["disabled"]["status"] == "DISABLED"
            and primary["disabled"]["disabled"] is True
            and count(primary["disabled"]) == count(primary["disable"]),
        "second_link_continuity": all(v["name"] == "tm2_realtime"
            and v["status"] == "OK" and v["disabled"] is False
            for v in secondary.values())
            and count(secondary["other_during"]) > count(secondary["other_before"]),
        "recovery": primary["enable"]["disabled"] is False
            and primary["recovery"]["status"] == "OK"
            and primary["recovery"]["disabled"] is False
            and count(primary["recovery"]) > count(primary["disabled"]),
        "summary_counts": summary["data_in_counts"]
            == {name: count(value) for name, value in {**primary, **secondary}.items()},
        "process_and_log": (summary["server_log_sha256"] == sha(evidence / "server.log")
            and "Security is disabled" in log
            and "POST /api/links/simulator/tm_realtime:disable 200" in log
            and "POST /api/links/simulator/tm_realtime:enable 200" in log
            and "Stopped instance 'simulator'" in log),
        "trial_ceiling": (summary["outcome"] == "GROUND_LINK_INGRESS_INTERRUPTED_AND_RESTORED"
            and summary["elapsed_seconds"] <= plan["wall_time_cap_seconds"]
            and summary["post_actions"] == 3),
    }
    return checks
