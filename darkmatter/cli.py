"""DarkMatter local atomic runner and evidence reviewer."""

from __future__ import annotations

import argparse
import json
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .adapters import BUILTIN
from .core import DarkMatterError, catalog, contract, read, review_run, run, save, sha
from .profiles import create_profile, validate_profile


def demo(output: Path | None, categories: list[str], atomic_ids: list[str]) -> dict:
    cases = [item for item in catalog() if item.get("case")]
    if categories:
        cases = [item for item in cases if item["category"] in categories]
    if atomic_ids:
        cases = [item for item in cases if item["id"] in atomic_ids]
    if not cases or len(cases) != len({item["id"] for item in cases}):
        raise DarkMatterError("no distinct contained-mission atomics selected")
    if atomic_ids and set(atomic_ids) != {item["id"] for item in cases}:
        raise DarkMatterError("unknown or unsupported demo atomic")
    if output is None:
        tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = Path.cwd() / "darkmatter-runs" / f"demo-{tag}-{secrets.token_hex(3)}"
    output = output.absolute()
    if output.exists():
        raise DarkMatterError("campaign output must be new")
    output.mkdir(parents=True)
    rows = []
    for item in cases:
        folder = output / "runs" / item["id"]
        outcome = run("contained-mission", folder, Path.cwd(), atomic_id=item["id"])
        rows.append({"atomic_id": item["id"], "name": item["name"],
                     "category": item["category"], "sparta_candidate": item["sparta_id"],
                     "outcome": outcome["result"]["outcome"],
                     "proof_tier": outcome["result"]["proof_tier"],
                     "review_sha256": sha(folder / "review.json")})
    campaign = {"schema": 1, "kind": "darkmatter_demo_campaign", "model": "contained-mission-v1",
                "proof_tier": "synthetic_mission_model", "executed": len(rows), "rows": rows,
                "limitations": ["All results are deterministic contained-model observations.",
                                "They do not add FlatSat, cFS, or mission-hardware execution credit."]}
    save(output / "campaign.json", campaign)
    report = ["# DarkMatter contained mission demo", "", f"Executed: {len(rows)} atomics; all evidence bundles reviewed.",
              "", "Each case runs a control and probe from the same starting state, then records recovery.",
              "Proof tier: synthetic mission model. The probe profiles intentionally contain weaknesses.",
              "", "| Atomic | Behavior | SPARTA candidate | Outcome |", "| --- | --- | --- | --- |"]
    for row in rows:
        report.append(f"| {row['atomic_id']} | {row['name']} | {row['sparta_candidate'] or 'unmapped'} | {row['outcome']} |")
    report += ["", "Run `darkmatter review <this-directory>` to recheck every bundle and the campaign manifest.",
               "The model demonstrates test mechanics; it does not establish a vulnerability in an external stack.", ""]
    (output / "report.md").write_text("\n".join(report), encoding="utf-8")
    save(output / "campaign-manifest.json", {"schema": 1, "campaign_sha256": sha(output / "campaign.json"),
                                             "report_sha256": sha(output / "report.md")})
    return {"output": str(output), "executed": len(rows), "reviewed": len(rows),
            "report": str(output / "report.md"), "proof_tier": "synthetic_mission_model"}


def review_campaign(output: Path) -> dict:
    output = output.resolve(strict=True)
    campaign, manifest = (read(output / name) for name in ("campaign.json", "campaign-manifest.json"))
    checks = {"campaign_hash": manifest["campaign_sha256"] == sha(output / "campaign.json"),
              "report_hash": manifest["report_sha256"] == sha(output / "report.md"),
              "row_count": campaign["executed"] == len(campaign["rows"])
                  and len(campaign["rows"]) == len({row["atomic_id"] for row in campaign["rows"]})}
    valid_ids = {item["id"] for item in catalog() if item.get("case")}
    for row in campaign["rows"]:
        if row["atomic_id"] not in valid_ids:
            raise DarkMatterError("campaign contains unknown atomic")
        folder = output / "runs" / row["atomic_id"]
        check = review_run(folder)
        checks[row["atomic_id"]] = (check["decision"] == "PASS"
                                     and sha(folder / "review.json") == row["review_sha256"]
                                     and read(folder / "result.json")["outcome"] == row["outcome"])
    return {"decision": "PASS" if all(checks.values()) else "FAIL", "checks": checks,
            "executed": campaign["executed"], "proof_tier": campaign["proof_tier"]}


def pin_cfs(source_dir: Path, runtime_dir: Path, output: Path) -> dict:
    from .adapters.cfs_sample import runtime_digest

    if output.exists():
        raise DarkMatterError("target pin output must be new")
    source = source_dir.resolve(strict=True)
    runtime = runtime_dir.resolve(strict=True)
    git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
    commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(git + ["status", "--porcelain", "--ignore-submodules=none"], text=True).strip()
    if dirty:
        raise DarkMatterError("cFS source tree is dirty")
    value = {"schema": 1, "kind": "darkmatter_cfs_sample_target",
             "target_id": "cfs-v7.0.1-sample-udp", "source_dir": str(source),
             "source_commit": commit, "runtime_dir": str(runtime),
             "runtime_tree_sha256": runtime_digest(runtime),
             "binary_sha256": sha(runtime / "core-cpu1")}
    output.parent.mkdir(parents=True, exist_ok=True)
    save(output, value)
    return value


def pin_yamcs(source_dir: Path, output: Path) -> dict:
    if output.exists():
        raise DarkMatterError("target pin output must be new")
    source = source_dir.resolve(strict=True)
    git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
    commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(git + ["status", "--porcelain", "--ignore-submodules=none"], text=True).strip()
    if commit != "7ef44eb27391c97aa14b963bff4e7bb36a9b64e6" or dirty:
        raise DarkMatterError("expected a clean Yamcs 5.14.3 source checkout")
    artifacts = ["yamcs-core/target/yamcs-core-5.14.3.jar",
                 "simulator/target/simulator-5.14.3.jar",
                 "yamcs-tse/target/yamcs-tse-5.14.3.jar",
                 "yamcs-web/target/yamcs-web-5.14.3.jar",
                 "examples/simulation/target/simulation-5.14.3.jar",
                 "examples/simulation/src/main/yamcs/etc/yamcs.yaml",
                 "examples/simulation/src/main/yamcs/etc/yamcs.simulator.yaml"]
    value = {"schema": 1, "kind": "darkmatter_yamcs_simulation_target",
             "target_id": "yamcs-5.14.3-simulation", "source_dir": str(source),
             "source_commit": commit,
             "artifacts_sha256": {name: sha(source / name) for name in artifacts}}
    output.parent.mkdir(parents=True, exist_ok=True)
    save(output, value)
    return value


def pin_fprime(source_dir: Path, venv_dir: Path, output: Path) -> dict:
    if output.exists():
        raise DarkMatterError("target pin output must be new")
    source = source_dir.resolve(strict=True)
    venv = venv_dir.resolve(strict=True)
    git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
    commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(git + ["status", "--porcelain", "--ignore-submodules=none"], text=True).strip()
    if commit != "1a83bb878be673f405d5de3c0cc5ed37b5fc3596" or dirty:
        raise DarkMatterError("expected a clean F Prime v4.4.0 source checkout")
    built = source / "TestDeploymentsProject/build-artifacts/Linux/Ref"
    artifacts = ["TestDeploymentsProject/build-artifacts/Linux/Ref/bin/Ref",
                 "TestDeploymentsProject/build-artifacts/Linux/Ref/dict/RefTopologyDictionary.json",
                 "TestDeploymentsProject/Ref/fprime-gds.yml", "requirements.txt"]
    version = subprocess.check_output([str(venv / "bin/python"), "-c",
        "import importlib.metadata; print(importlib.metadata.version('fprime-gds'))"], text=True).strip()
    if version != "4.4.0" or not (built / "bin/Ref").is_file():
        raise DarkMatterError("F Prime Ref build or GDS version missing")
    value = {"schema": 1, "kind": "darkmatter_fprime_ref_target",
             "target_id": "fprime-v4.4.0-ref", "source_dir": str(source),
             "venv_dir": str(venv), "source_commit": commit,
             "gds_version": version,
             "artifacts_sha256": {name: sha(source / name) for name in artifacts}}
    output.parent.mkdir(parents=True, exist_ok=True)
    save(output, value)
    return value


def compare(left: Path, right: Path, output: Path) -> dict:
    if output.exists():
        raise DarkMatterError("comparison output must be new")
    a, b = (read(Path(folder) / "result.json") for folder in (left, right))
    ar, br = (review_run(Path(folder)) for folder in (left, right))
    def build_id(row: dict) -> str | None:
        return row.get("build_id") or row.get("build_sha256") or row.get("model_build")
    def visibility_pattern(row: dict) -> list[int] | None:
        return row.get("event_counts_by_stage") or row.get("visible_noop_events_by_stage")
    def processed_noops(row: dict) -> int | None:
        return row.get("sample_processed_noops") or row.get("flight_processed_noops")
    same_target = a["target_id"] == b["target_id"]
    if (ar["decision"] != "PASS" or br["decision"] != "PASS"
            or a["atomic_id"] != b["atomic_id"]
            or a["atomic_id"] != contract(a["atomic_id"])["id"]
            or (same_target and (a["adapter_id"] != b["adapter_id"]
                                 or build_id(a) is None or build_id(a) == build_id(b)))):
        raise DarkMatterError("comparison requires two reviewed targets or distinct builds under one atomic")
    atomic = contract(a["atomic_id"])
    sparta = atomic.get("sparta_id", atomic.get("sparta_subtechnique"))
    if a.get("sparta_id", a.get("sparta_subtechnique")) != sparta or b.get("sparta_id", b.get("sparta_subtechnique")) != sparta:
        raise DarkMatterError("SPARTA bindings differ across targets")
    result = {"schema": 1, "kind": "darkmatter_cross_stack_comparison",
              "comparison_type": "builds" if same_target else "targets",
              "atomic_id": a["atomic_id"], "sparta_id": sparta,
              "targets": [{"adapter_id": row["adapter_id"], "target_id": row["target_id"],
                           "build_id": build_id(row),
                           "environment": row["environment"], "proof_tier": row["proof_tier"],
                           "new_target_contact": row["new_target_contact"],
                           "processed_deltas": row.get("processed_deltas"), "exact_replay": row.get("exact_replay"),
                           "selected_event_visibility_pattern": visibility_pattern(row),
                           "processed_noop_count": processed_noops(row),
                           "command_submissions": row.get("command_submissions"),
                           "outcome": row.get("outcome"), "restored": row["restored"],
                           "review_sha256": sha(Path(folder) / "review.json")}
                          for row, folder in ((a, left), (b, right))],
              "shared_contract": atomic.get("name"),
              "shared_effect_pattern": visibility_pattern(a)
                  if visibility_pattern(a) is not None and visibility_pattern(a) == visibility_pattern(b) else None,
              "observed_differences": {key: [a.get(key), b.get(key)] for key in
                                       ("outcome", "restored", "exact_replay", "processed_deltas")
                                       if a.get(key) != b.get(key)},
              "transfer_limit": "Target outcomes and proof tiers remain local to each adapter; this comparison does not imply mission-wide transfer.",
              "no_new_sparta_coverage_by_comparison": True}
    if processed_noops(a) != processed_noops(b):
        result["observed_differences"]["processed_noop_count"] = [processed_noops(a), processed_noops(b)]
    output.parent.mkdir(parents=True, exist_ok=True)
    save(output, result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DarkMatter spacecraft lab atomics")
    sub = parser.add_subparsers(dest="command", required=True)
    list_cmd = sub.add_parser("list")
    list_cmd.add_argument("--json", action="store_true")
    target_cmd = sub.add_parser("target")
    target_sub = target_cmd.add_subparsers(dest="target_command", required=True)
    target_init = target_sub.add_parser("init")
    target_init.add_argument("--adapter", default="my-lab")
    target_init.add_argument("--target-id")
    target_init.add_argument("--build-id")
    target_init.add_argument("--output", type=Path, default=Path("darkmatter-target.json"))
    target_check = target_sub.add_parser("check")
    target_check.add_argument("profile", type=Path)
    target_list = target_sub.add_parser("list")
    target_list.add_argument("profile", type=Path)
    coverage_cmd = sub.add_parser("coverage")
    coverage_cmd.add_argument("--campaign", type=Path)
    coverage_cmd.add_argument("--evidence", type=Path, action="append", default=[])
    coverage_cmd.add_argument("--output", type=Path)
    for command in ("demo", "campaign"):
        selected = sub.add_parser(command)
        selected.add_argument("--output", type=Path)
        selected.add_argument("--category", action="append", default=[])
        selected.add_argument("--atomic", action="append", default=[])
    pin = sub.add_parser("pin-cfs")
    pin.add_argument("--source-dir", type=Path, required=True)
    pin.add_argument("--runtime-dir", type=Path, required=True)
    pin.add_argument("--output", type=Path, required=True)
    pin_yamcs_cmd = sub.add_parser("pin-yamcs")
    pin_yamcs_cmd.add_argument("--source-dir", type=Path, required=True)
    pin_yamcs_cmd.add_argument("--output", type=Path, required=True)
    pin_fprime_cmd = sub.add_parser("pin-fprime")
    pin_fprime_cmd.add_argument("--source-dir", type=Path, required=True)
    pin_fprime_cmd.add_argument("--venv-dir", type=Path, required=True)
    pin_fprime_cmd.add_argument("--output", type=Path, required=True)
    perform = sub.add_parser("run")
    perform.add_argument("--adapter")
    perform.add_argument("--workspace", type=Path, default=Path.cwd())
    perform.add_argument("--target", type=Path)
    perform.add_argument("--profile", type=Path)
    perform.add_argument("--output", type=Path, required=True)
    perform.add_argument("--atomic", default="DM-REPLAY-NOOP-1")
    review = sub.add_parser("review")
    review.add_argument("output", type=Path)
    comparison = sub.add_parser("compare")
    comparison.add_argument("left", type=Path)
    comparison.add_argument("right", type=Path)
    comparison.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            payload = {"atomics": [{"id": item["id"], "name": item.get("name"),
                                    "category": item.get("category"),
                                    "sparta_candidate": item.get("sparta_id", item.get("sparta_subtechnique"))}
                                   for item in catalog()], "builtin_adapters": sorted(BUILTIN)}
            if not args.json:
                for item in payload["atomics"]:
                    print(f"{item['id']:<17} {str(item['category'] or 'reference'):<13} "
                          f"{str(item['sparta_candidate'] or 'unmapped'):<12} {item['name']}")
                print(f"\nAdapters: {', '.join(payload['builtin_adapters'])}")
                return 0
        elif args.command == "target":
            if args.target_command == "init":
                payload = create_profile(args.output, args.adapter, args.target_id, args.build_id)
            elif args.target_command == "list":
                profile = validate_profile(args.profile)
                applicable = [item for item in catalog() if item.get("capability") in profile["capabilities"]]
                payload = {"target_id": profile["target_id"], "adapter_id": profile["adapter_id"],
                           "declared_applicable": [{"id": item["id"], "name": item["name"],
                                                    "required_capability": item["capability"]}
                                                   for item in applicable],
                           "note": "Capability match only; an adapter may support fewer cases and must enforce its own contract."}
            else:
                payload = {"decision": "PASS", "profile": validate_profile(args.profile)}
        elif args.command == "coverage":
            from .coverage import build_coverage
            ledger = build_coverage(args.campaign, args.evidence)
            if args.output is not None:
                if args.output.exists():
                    raise DarkMatterError("coverage output must be new")
                args.output.parent.mkdir(parents=True, exist_ok=True)
                save(args.output, ledger)
            payload = {"sparta_version": ledger["sparta_version"],
                       "summary": ledger["summary"],
                       "output": str(args.output) if args.output else None,
                       "claim_limit": ledger["claim_limit"]}
        elif args.command in ("demo", "campaign"):
            payload = demo(args.output, args.category, args.atomic)
        elif args.command == "pin-cfs":
            payload = pin_cfs(args.source_dir, args.runtime_dir, args.output)
        elif args.command == "pin-yamcs":
            payload = pin_yamcs(args.source_dir, args.output)
        elif args.command == "pin-fprime":
            payload = pin_fprime(args.source_dir, args.venv_dir, args.output)
        elif args.command == "run":
            if args.profile is not None:
                if args.adapter is not None or args.target is not None:
                    raise DarkMatterError("use either --profile or --adapter/--target")
                profile = validate_profile(args.profile)
                payload = run(profile["adapter_id"], args.output, args.workspace, args.profile, args.atomic)
            else:
                if args.adapter is None:
                    raise DarkMatterError("--adapter or --profile required")
                payload = run(args.adapter, args.output, args.workspace, args.target, args.atomic)
        elif args.command == "review":
            payload = review_campaign(args.output) if (args.output / "campaign.json").exists() else review_run(args.output)
        else:
            payload = compare(args.left, args.right, args.output)
    except (DarkMatterError, OSError, ValueError, KeyError) as exc:
        parser.exit(2, f"DarkMatter stopped: {exc}\n")
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 1 if args.command == "review" and payload["decision"] != "PASS" else 0


if __name__ == "__main__":
    raise SystemExit(main())
