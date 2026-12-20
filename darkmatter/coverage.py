"""Mission-neutral SPARTA index with explicit execution proof tiers."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from importlib import resources
from pathlib import Path

from .core import DarkMatterError, catalog, read, review_run, save, sha


def packaged_json(name: str) -> dict:
    with resources.files("darkmatter").joinpath(f"atomics/{name}").open("rb") as stream:
        return json.load(stream)


def build_coverage(campaign: Path | None = None, evidence: list[Path] | None = None) -> dict:
    reference = packaged_json("sparta_index_4_0_1.json")
    designs = packaged_json("prerequisites_v1.json")
    if reference["schema"] != 1 or len(reference["rows"]) != 270 or designs["schema"] != 1:
        raise DarkMatterError("unexpected pinned SPARTA reference")
    proposals = defaultdict(list)
    for atomic in catalog():
        sparta_id = atomic.get("sparta_id", atomic.get("sparta_subtechnique"))
        if sparta_id:
            proposals[sparta_id].append({"atomic_id": atomic["id"],
                                         "capability": atomic.get("capability"),
                                         "demo_executable": bool(atomic.get("case"))})
    design_by_id = {row["id"]: row for row in designs["rows"]}
    records = defaultdict(list)
    if campaign is not None:
        from .cli import review_campaign
        review = review_campaign(campaign)
        if review["decision"] != "PASS":
            raise DarkMatterError("campaign review failed")
        for row in read(campaign / "campaign.json")["rows"]:
            atomic = next(item for item in catalog() if item["id"] == row["atomic_id"])
            if atomic["sparta_id"]:
                records[atomic["sparta_id"]].append({"atomic_id": atomic["id"],
                    "proof_tier": row["proof_tier"], "bundle": row["atomic_id"],
                    "outcome": row["outcome"]})
    for folder in evidence or []:
        review = review_run(folder)
        if review["decision"] != "PASS":
            raise DarkMatterError(f"evidence review failed: {folder}")
        result = read(folder / "result.json")
        sparta_id = result.get("sparta_id", result.get("sparta_subtechnique"))
        if sparta_id:
            records[sparta_id].append({"atomic_id": result["atomic_id"],
                "proof_tier": result["proof_tier"], "bundle": folder.name,
                "manifest_sha256": sha(folder / "manifest.json"),
                "outcome": result.get("outcome", "reviewed")})
    taxonomy_ids = {row["id"] for row in reference["rows"]}
    if any(key not in taxonomy_ids for key in proposals) or any(key not in taxonomy_ids for key in records):
        raise DarkMatterError("candidate mapping is absent from pinned SPARTA taxonomy")
    ledger = []
    for row in reference["rows"]:
        design = design_by_id.get(row["id"])
        ledger.append({**row, "applicability": "mission_specific_unassessed",
                       "candidate_atomics": proposals[row["id"]],
                       "design_only_prerequisite": design["blocker"] if design else None,
                       "design_only_fixture_boundary": design["boundary"] if design else None,
                       "execution_records": records[row["id"]]})
    tiers = Counter(item["proof_tier"] for entries in records.values() for item in entries)
    return {"schema": 1, "kind": "darkmatter_sparta_coverage_ledger",
            "sparta_version": reference["sparta_version"],
            "stix_sha256": reference["source_stix_sha256"],
            "summary": {"taxonomy_rows": len(ledger),
                        "rows_with_candidate_atomics": sum(bool(row["candidate_atomics"]) for row in ledger),
                        "rows_with_execution_records": sum(bool(row["execution_records"]) for row in ledger),
                        "execution_records_by_tier": dict(sorted(tiers.items())),
                        "mission_applicability_adjudicated": 0},
            "claim_limit": "This is a taxonomy ledger; applicability and effects require a specific target and evidence.",
            "rows": ledger}
