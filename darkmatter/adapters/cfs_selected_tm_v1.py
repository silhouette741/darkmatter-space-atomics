"""Pinned cFS selected telemetry suppression atomic."""

from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path

from darkmatter.adapters.cfs_sample import runtime_digest
from darkmatter.adapters.cfs_selected_tm_review import review as review_raw
from darkmatter.core import DarkMatterError, RunContext, read, save, sha


class CfsSelectedTmV1Adapter:
    api_version = 1
    adapter_id = "cfs-selected-tm-v1"
    environment = "isolated_cfs_sample_udp"
    active_target = True
    capabilities = ("telemetry.selective_visibility",)

    def run(self, context: RunContext) -> dict:
        if context.atomic["id"] != "DM-CFS-TMSUP-001" or context.target is None:
            raise DarkMatterError("pinned target and DM-CFS-TMSUP-001 required")
        if sorted(name for _, name in socket.if_nameindex()) != ["lo"]:
            raise DarkMatterError("run inside a loopback-only network namespace")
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
        if (commit != target["source_commit"]
                or commit != "088b2fa828db9ff7e00733f1908e0eeb59f66ce3"
                or to_commit != "38f7312ec4c1109b8f1c0738730b6e5ac5860f05"
                or dirty or sha(runtime / "core-cpu1") != target["binary_sha256"]
                or runtime_digest(runtime) != target["runtime_tree_sha256"]):
            raise DarkMatterError("cFS source or runtime differs from target pin")
        module_dir = Path(__file__).parent
        plan = {
            "schema": 1, "experiment_id": "darkmatter-cfs-selected-tm-v1",
            "source_commit": commit, "to_lab_commit": to_commit,
            "cpu1_sha256": target["binary_sha256"],
            "runner_sha256": sha(module_dir / "cfs_selected_tm_trial.py"),
            "capture_wrapper_sha256": sha(module_dir / "cfs_selected_tm_capture.py"),
            "sparta_candidates": ["DE-0002.03"],
            "hypothesis": "Removing the selected event subscription hides sample events at the collector while app processing and housekeeping continue.",
            "event_mid": 0x0808, "health_mid": 0x0880,
            "action_cap": 11, "stage_timeout_seconds": 3,
            "total_timeout_seconds": 30,
            "negative_control": "wrong-length removal leaves the next sample event visible",
            "recovery": "re-add event stream and observe two more sample events",
            "capture_interface": "lo", "capture_filter": "udp dst port 1234",
            "claim_ceiling": "selected sample event telemetry loss; no RF, authorization or operational consequence measured",
        }
        save(context.output / "plan.json", plan)
        completed = subprocess.run(
            [sys.executable, "-m", "darkmatter.adapters.cfs_selected_tm_capture",
             "--cpu-dir", str(runtime), "--source-root", str(source),
             "--plan", str(context.output / "plan.json"),
             "--output-dir", str(context.output / "evidence")],
            capture_output=True, text=True, timeout=90)
        if completed.returncode:
            raise DarkMatterError("cFS selected TM trial stopped: "
                                  + (completed.stderr.strip() or completed.stdout.strip())[-1200:])
        checks = review_raw(context.output)
        if not all(checks.values()):
            raise DarkMatterError(f"cFS selected TM witness differs: {[k for k, v in checks.items() if not v]}")
        result = read(context.output / "evidence/run-result.json")
        return {"schema": 1, "adapter_id": self.adapter_id,
                "atomic_id": context.atomic["id"], "sparta_id": context.atomic["sparta_id"],
                "environment": self.environment, "target_id": target["target_id"],
                "build_sha256": target["binary_sha256"], "outcome": "OBSERVED",
                "final_counts": result["final_counts"], "raw_witness_checks": checks,
                "restored": True, "new_target_contact": True,
                "proof_tier": "separate_stack_sample_udp_bounded",
                "limitations": ["TO_LAB subscription commands were sent by the lab harness; no authorization boundary was tested.",
                                "The app log and loopback UDP collector share one host; no external operator response was measured.",
                                "This is an isolated cFS sample stack, not FlatSat hardware or RF."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        checks = review_raw(context.output)
        target = read(context.output / "target-input.json")
        return {
            "raw_witness": all(checks.values()) and checks == result["raw_witness_checks"],
            "target_pin": (target["target_id"] == result["target_id"]
                           and target["binary_sha256"] == result["build_sha256"]),
            "effect": result["final_counts"]["app_sample_noops"] == 5
                and result["final_counts"]["collector_sample_noops"] == 4
                and result["final_counts"]["collector_to_hk_packets"] == 2,
            "recovery": result["restored"] is True and checks["selected_event_gap"],
            "scope": result["outcome"] == "OBSERVED" and result["new_target_contact"] is True,
        }
