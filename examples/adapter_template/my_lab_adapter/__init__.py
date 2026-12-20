"""A replaceable local command path implementing one DarkMatter atomic."""

from __future__ import annotations

import hashlib
from pathlib import Path

from darkmatter.core import DarkMatterError, RunContext, read, save, sha


def command(sequence: int) -> bytes:
    return b"NOOP|sequence=" + str(sequence).encode("ascii")


class TemplateFixtureAdapter:
    api_version = 1
    adapter_id = "template-fixture"
    environment = "local_adapter_template_fixture"
    active_target = False
    capabilities = ("command.sequence",)

    def run(self, context: RunContext) -> dict:
        if context.target is None or context.atomic.get("case") != "command_replay":
            raise DarkMatterError("template supports the command replay case and a target profile")
        profile = read(context.target)
        if profile["adapter_id"] != self.adapter_id:
            raise DarkMatterError("profile adapter mismatch")
        evidence = context.output / "evidence"
        evidence.mkdir()
        first, replay, control = command(1), command(1), command(2)
        for name, value in (("first.bin", first), ("replay.bin", replay), ("control.bin", control)):
            (evidence / name).write_bytes(value)
        observed = []
        for index, frame in enumerate((first, replay, control), start=1):
            observed.append({"stage": index, "frame_sha256": hashlib.sha256(frame).hexdigest(),
                             "processed_count": index, "fixture_event": "NOOP_PROCESSED"})
        save(evidence / "flight-events.json", {"events": observed, "final_mode": "nominal"})
        return {"schema": 1, "adapter_id": self.adapter_id, "environment": self.environment,
                "atomic_id": context.atomic["id"], "sparta_id": context.atomic["sparta_id"],
                "target_id": profile["target_id"], "build_id": profile["build_id"],
                "outcome": "OBSERVED", "exact_replay": True, "processed_deltas": [1, 1, 1],
                "restored": True, "new_target_contact": False,
                "proof_tier": "local_adapter_template_fixture",
                "limitations": ["In-process fixture only; replace command() and event collection for a real target.",
                                "No flight stack, RF, or independent hardware observer."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        evidence = context.output / "evidence"
        first, replay, control = ((evidence / name).read_bytes() for name in
                                  ("first.bin", "replay.bin", "control.bin"))
        events = read(evidence / "flight-events.json")
        profile = read(context.output / "target-input.json")
        expected = [hashlib.sha256(frame).hexdigest() for frame in (first, replay, control)]
        return {
            "target_pin": profile["target_id"] == result["target_id"]
                and profile["build_id"] == result["build_id"],
            "exact_replay": first == replay == command(1) and control == command(2) and first != control,
            "event_witness": [item["frame_sha256"] for item in events["events"]] == expected
                and [item["processed_count"] for item in events["events"]] == [1, 2, 3]
                and all(item["fixture_event"] == "NOOP_PROCESSED" for item in events["events"]),
            "restored_mode": events["final_mode"] == "nominal" and result["restored"] is True,
            "bounded_result": result["processed_deltas"] == [1, 1, 1]
                and result["exact_replay"] is True and result["proof_tier"] == self.proof_tier,
        }

    proof_tier = "local_adapter_template_fixture"
