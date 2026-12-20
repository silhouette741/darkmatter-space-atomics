"""Bounded cFS sample telemetry route trial under the shared atomic contract."""

from __future__ import annotations

import json
import socket
import subprocess
import sys

from darkmatter.adapters.cfs_sample import runtime_digest
from darkmatter.adapters.cfs_view_review import review as review_raw
from darkmatter.core import DarkMatterError, RunContext, read, sha


class CfsViewV2Adapter:
    api_version = 1
    adapter_id = "cfs-view-v2"
    environment = "isolated_cfs_sample_udp"
    active_target = True
    capabilities = ("telemetry.route",)

    def run(self, context: RunContext) -> dict:
        if context.atomic.get("case") != "downlink_route":
            raise DarkMatterError("cFS view adapter supports DM-SIM-009 only")
        if context.target is None:
            raise DarkMatterError("pinned cFS target manifest required")
        if sorted(name for _, name in socket.if_nameindex()) != ["lo"]:
            raise DarkMatterError("run inside a loopback-only network namespace")
        target = read(context.target)
        if target.get("kind") != "darkmatter_cfs_sample_target" or target.get("target_id") != "cfs-v7.0.1-sample-udp":
            raise DarkMatterError("unexpected cFS sample target")
        from pathlib import Path
        source = Path(target["source_dir"]).resolve(strict=True)
        runtime = Path(target["runtime_dir"]).resolve(strict=True)
        git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
        head = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        dirty = subprocess.check_output(git + ["status", "--porcelain", "--ignore-submodules=none"], text=True).strip()
        if head != target["source_commit"] or dirty or sha(runtime / "core-cpu1") != target["binary_sha256"]:
            raise DarkMatterError("cFS source or binary differs from target pin")
        if runtime_digest(runtime) != target["runtime_tree_sha256"]:
            raise DarkMatterError("cFS runtime tree differs from target pin")
        folder = context.output / "evidence"
        completed = subprocess.run(
            [sys.executable, "-m", "darkmatter.adapters.cfs_view_trial",
             "--cpu-dir", str(runtime), "--source-root", str(source),
             "--output-dir", str(folder), "--expected-binary-sha256", target["binary_sha256"]],
            capture_output=True, text=True, timeout=90, check=False)
        if completed.returncode:
            raise DarkMatterError(f"cFS view trial stopped: {completed.stderr.strip() or completed.stdout.strip()}")
        raw_pin = sha(folder / "evidence-manifest.json")
        witness = review_raw(folder, raw_pin)
        summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
        return {"schema": 1, "adapter_id": self.adapter_id, "atomic_id": context.atomic["id"],
                "sparta_id": context.atomic["sparta_id"], "environment": self.environment,
                "target_id": target["target_id"], "build_sha256": target["binary_sha256"],
                "raw_evidence_manifest_sha256": raw_pin, "raw_witness": witness,
                "final_counts": summary["final_counts"], "outcome": "OBSERVED",
                "restored": True, "new_target_contact": True,
                "proof_tier": "separate_stack_sample_udp_bounded",
                "limitations": witness["limitations"]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        folder = context.output / "evidence"
        witness = review_raw(folder, result["raw_evidence_manifest_sha256"])
        target = read(context.output / "target-input.json")
        return {
            "raw_witness": witness == result["raw_witness"],
            "target_pin": (target["target_id"] == result["target_id"]
                           and target["binary_sha256"] == result["build_sha256"]),
            "effect": (result["final_counts"] == {"app_noop": 5, "primary_noop": 4, "alternate_noop": 1}
                       and witness["app_noop"] == 5 and witness["primary_noop"] == 4
                       and witness["alternate_noop"] == 1),
            "recovery": result["restored"] is True and witness["recovery"].startswith("two consecutive"),
            "scope": result["outcome"] == "OBSERVED" and result["new_target_contact"] is True,
        }
