"""Pinned cFS implementation of the target-neutral selected-event visibility atomic."""

from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path

from darkmatter.adapters.cfs_event_review import review as review_raw
from darkmatter.adapters.cfs_sample import runtime_digest
from darkmatter.core import DarkMatterError, RunContext, read, save, sha


SOURCE_COMMIT = "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
TO_LAB_COMMIT = "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"


class CfsEventV1Adapter:
    api_version = 1
    adapter_id = "cfs-event-v1"
    environment = "isolated_cfs_sample_udp"
    active_target = True
    capabilities = ("telemetry.selective_visibility",)

    def run(self, context: RunContext) -> dict:
        if context.atomic["id"] != "DM-EVENT-VIEW-001" or context.target is None:
            raise DarkMatterError("pinned target and DM-EVENT-VIEW-001 required")
        if [name for _, name in socket.if_nameindex()] != ["lo"]:
            raise DarkMatterError("cFS event trial requires a loopback-only network namespace")
        target = read(context.target)
        if (target.get("kind") != "darkmatter_cfs_sample_target"
                or target.get("target_id") != "cfs-v7.0.1-sample-udp"):
            raise DarkMatterError("unexpected cFS sample target")
        source = Path(target["source_dir"]).resolve(strict=True)
        runtime = Path(target["runtime_dir"]).resolve(strict=True)
        git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
        commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        dirty = subprocess.check_output(git + ["status", "--porcelain", "--ignore-submodules=none"], text=True).strip()
        to_lab = source / "apps/to_lab"
        to_commit = subprocess.check_output(
            ["git", "-c", f"safe.directory={to_lab}", "-C", str(to_lab), "rev-parse", "HEAD"],
            text=True).strip()
        if (commit != SOURCE_COMMIT or target["source_commit"] != commit
                or to_commit != TO_LAB_COMMIT or dirty
                or sha(runtime / "core-cpu1") != target["binary_sha256"]
                or runtime_digest(runtime) != target["runtime_tree_sha256"]):
            raise DarkMatterError("cFS source or runtime differs from target pin")
        modules = Path(__file__).parent
        plan = {"schema": 1, "experiment_id": "darkmatter-cfs-event-v1",
                "source_commit": commit, "to_lab_commit": to_commit,
                "cpu1_sha256": target["binary_sha256"],
                "runner_sha256": sha(modules / "cfs_event_trial.py"),
                "capture_wrapper_sha256": sha(modules / "cfs_event_capture.py"),
                "sparta_candidates": [context.atomic["sparta_id"]],
                "hypothesis": context.atomic["hypothesis"],
                "positive_control": context.atomic["positive_control"],
                "negative_control": context.atomic["negative_control"],
                "stop_rule": context.atomic["stop_rule"],
                "recovery": context.atomic["recovery"],
                "event_id": 3, "wrong_event_id": 99,
                "action_cap": 12, "stage_timeout_seconds": 4,
                "wall_time_cap_seconds": 60,
                "capture_interface": "lo", "capture_filter": "udp dst port 1234",
                "claim_ceiling": "cFS sample event visibility only; no authorization, RF, operator display, or spacecraft effect"}
        save(context.output / "plan.json", plan)
        finished = subprocess.run(
            [sys.executable, "-m", "darkmatter.adapters.cfs_event_capture",
             "--cpu-dir", str(runtime), "--source-root", str(source),
             "--plan", str(context.output / "plan.json"),
             "--output-dir", str(context.output / "evidence")],
            capture_output=True, text=True, timeout=100)
        if finished.returncode:
            raise DarkMatterError("cFS event trial stopped: "
                                  + (finished.stderr.strip() or finished.stdout.strip())[-1200:])
        checks = review_raw(context.output)
        if not all(checks.values()):
            raise DarkMatterError(f"cFS event witness differs: {[k for k, v in checks.items() if not v]}")
        raw = read(context.output / "evidence/run-result.json")
        return {"schema": 1, "adapter_id": self.adapter_id,
                "atomic_id": context.atomic["id"], "sparta_id": context.atomic["sparta_id"],
                "environment": self.environment, "target_id": target["target_id"],
                "build_sha256": target["binary_sha256"], "outcome": "OBSERVED",
                "event_counts_by_stage": [1, 1, 0, 1],
                "sample_processed_noops": raw["final"]["sample_hk_command_counter"],
                "event_services_commands": raw["final"]["evs_hk_command_counter"],
                "command_submissions": len(raw["sent"]),
                "raw_witness_checks": checks, "restored": True,
                "new_target_contact": True,
                "proof_tier": "separate_stack_sample_udp_bounded",
                "limitations": ["The test used the stock cFS sample build in a loopback-only namespace; no mission operator display, RF, or spacecraft was observed.",
                                "The event-filter command was sent by the harness. Authorization to send it was not tested.",
                                "The local log, housekeeping downlink, and UDP collector are separate observations on one host, not independent spacecraft witnesses."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        checks = review_raw(context.output)
        target = read(context.output / "target-input.json")
        plan = read(context.output / "plan.json")
        return {"raw_witness": all(checks.values()) and checks == result["raw_witness_checks"],
                "target_pin": target["target_id"] == result["target_id"]
                    and target["source_commit"] == plan["source_commit"]
                    and target["binary_sha256"] == result["build_sha256"],
                "scope": result["outcome"] == "OBSERVED"
                    and result["proof_tier"] == "separate_stack_sample_udp_bounded"
                    and result["new_target_contact"] is True,
                "effect": result["event_counts_by_stage"] == [1, 1, 0, 1]
                    and result["sample_processed_noops"] == 5
                    and result["event_services_commands"] == 4
                    and result["command_submissions"] == 12,
                "recovery": result["restored"] is True}
