"""Contained mission-model adapter for immediate, no-hardware execution."""

from __future__ import annotations

import inspect
from pathlib import Path

from darkmatter.core import DarkMatterError, RunContext, catalog, read, save, sha
from darkmatter.simlab import Mission, PLANS, case_outcome, simulate_case


class ContainedMissionAdapter:
    api_version = 1
    adapter_id = "contained-mission"
    environment = "synthetic_contained_mission_v1"
    active_target = False
    capabilities = tuple(sorted(item["capability"] for item in catalog() if item.get("case")))

    def run(self, context: RunContext) -> dict:
        if context.target is not None:
            raise DarkMatterError("contained demo uses its packaged mission profile")
        case = context.atomic.get("case")
        if case not in PLANS:
            raise DarkMatterError("atomic is unsupported by contained mission")
        record = simulate_case(case)
        evidence = context.output / "evidence"
        evidence.mkdir()
        save(evidence / "trace.json", record)
        return {"schema": 1, "adapter_id": self.adapter_id, "environment": self.environment,
                "atomic_id": context.atomic["id"], "sparta_id": context.atomic["sparta_id"],
                "target_id": "contained-mission-v1", "model_build": record["model_build"],
                "model_source_sha256": sha(Path(inspect.getfile(Mission))),
                "case": case, "outcome": "OBSERVED" if case_outcome(case, record) else "UNEXPECTED",
                "restored": True, "new_target_contact": False,
                "trace_sha256": sha(evidence / "trace.json"),
                "proof_tier": "synthetic_mission_model",
                "limitations": ["Packaged model with deliberately weak probe policies.",
                                "No cFS, F Prime, Yamcs, RF, or spacecraft hardware contact.",
                                "Replaying the model checks consistency, not independent mission behavior."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        record = read(context.output / "evidence/trace.json")
        expected = simulate_case(context.atomic["case"])
        def continuous(trace: list[dict]) -> bool:
            return bool(trace) and all(trace[i]["after"] == trace[i + 1]["before"]
                                       for i in range(len(trace) - 1))
        return {
            "trace_hash": sha(context.output / "evidence/trace.json") == result["trace_sha256"],
            "deterministic_replay": record == expected,
            "control_continuity": continuous(record["control_trace"]),
            "probe_continuity": continuous(record["probe_trace"]),
            "same_initial_state": record["control_trace"][0]["before"] == record["probe_trace"][0]["before"],
            "predeclared_outcome": case_outcome(context.atomic["case"], record)
                and result["outcome"] == "OBSERVED",
            "recovery_record": record["probe_recovery"]["before"] == record["probe_final"]
                and record["probe_recovery"]["after"]["firmware"] == "v1"
                and record["probe_recovery"]["after"]["route"] == "primary",
            "model_binding": result["case"] == record["case"]
                and result["model_build"] == record["model_build"]
                and result["model_source_sha256"] == sha(Path(inspect.getfile(Mission)))
                and result["target_id"] == "contained-mission-v1"
                and result["proof_tier"] == "synthetic_mission_model",
        }
