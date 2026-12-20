"""Pinned cFS sample-ingest erroneous-input atomic."""

from __future__ import annotations

import socket
import subprocess
import sys
from importlib import resources
from pathlib import Path

from darkmatter.adapters.cfs_errin_review import EXPECTED, review as review_raw
from darkmatter.adapters.cfs_sample import runtime_digest
from darkmatter.core import DarkMatterError, RunContext, read, sha


class CfsErrinV1Adapter:
    api_version = 1
    adapter_id = "cfs-errin-v1"
    environment = "isolated_cfs_sample_udp"
    active_target = True
    capabilities = ("command.input_validation",)

    def run(self, context: RunContext) -> dict:
        if context.atomic["id"] != "DM-CFS-ERRIN-001" or context.target is None:
            raise DarkMatterError("pinned target and DM-CFS-ERRIN-001 required")
        if sorted(name for _, name in socket.if_nameindex()) != ["lo"]:
            raise DarkMatterError("cFS trial requires a loopback-only network namespace")
        target = read(context.target)
        if (target.get("kind") != "darkmatter_cfs_sample_target"
                or target.get("target_id") != "cfs-v7.0.1-sample-udp"):
            raise DarkMatterError("unexpected cFS sample target")
        source = Path(target["source_dir"]).resolve(strict=True)
        runtime = Path(target["runtime_dir"]).resolve(strict=True)
        git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
        commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        dirty = subprocess.check_output(git + ["status", "--porcelain", "--ignore-submodules=none"], text=True).strip()
        if (commit != target["source_commit"] or dirty
                or sha(runtime / "core-cpu1") != target["binary_sha256"]
                or runtime_digest(runtime) != target["runtime_tree_sha256"]):
            raise DarkMatterError("cFS source or runtime differs from target pin")
        rules = resources.files("darkmatter").joinpath("atomics/cfs_noop_detector.json")
        output = context.output / "evidence"
        trial = subprocess.run(
            [sys.executable, "-m", "darkmatter.adapters.cfs_errin_trial",
             "--cpu-dir", str(runtime), "--output-dir", str(output),
             "--expected-binary-sha256", target["binary_sha256"],
             "--detector-rules", str(rules)],
            capture_output=True, text=True, timeout=120, check=False)
        if trial.returncode:
            raise DarkMatterError(f"cFS sample input trial stopped: {trial.stderr.strip() or trial.stdout.strip()}")
        checks = review_raw(output)
        if not all(checks.values()):
            raise DarkMatterError(f"cFS sample input witness differs: {[k for k, v in checks.items() if not v]}")
        summary = read(output / "trial-summary.json")
        counts = {row["name"]: row["event_noop_count"] for row in summary["cases"]}
        return {"schema": 1, "adapter_id": self.adapter_id,
                "atomic_id": context.atomic["id"], "sparta_id": context.atomic["sparta_id"],
                "environment": self.environment, "target_id": target["target_id"],
                "build_sha256": target["binary_sha256"], "outcome": "OBSERVED",
                "app_event_counts": counts, "raw_witness_checks": checks,
                "restored": counts["recovery_baseline"] == 0,
                "new_target_contact": True, "proof_tier": "separate_stack_sample_udp_bounded",
                "limitations": ["cFS ci_lab/to_lab sample UDP applications only; no RF or flight link.",
                                "The sample path's checksum handling is not a mission vulnerability claim.",
                                "App log and separately bound telemetry collector share one host; no pcap ingress witness."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        checks = review_raw(context.output / "evidence")
        target = read(context.output / "target-input.json")
        return {
            "raw_witness": all(checks.values()) and checks == result["raw_witness_checks"],
            "target_pin": (target["target_id"] == result["target_id"]
                           and target["binary_sha256"] == result["build_sha256"]),
            "predeclared_pattern": result["app_event_counts"] == EXPECTED,
            "recovery": result["restored"] is True and checks["recovery_baseline"],
            "scope": result["outcome"] == "OBSERVED" and result["new_target_contact"] is True,
        }
