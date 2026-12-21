"""Small target-neutral execution, plugin, and evidence interface."""

from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import shutil
from dataclasses import dataclass
from importlib import metadata, resources
from pathlib import Path
from typing import Protocol


class DarkMatterError(RuntimeError):
    pass


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _catalog_resource(atomic_id: str) -> str:
    if atomic_id == "DM-REPLAY-NOOP-1":
        return "atomics/replay_noop_v1.json"
    if atomic_id == "DM-CFS-TMSUP-001":
        return "atomics/cfs_catalog_v2.json"
    if atomic_id.startswith("DM-YAMCS-"):
        return "atomics/yamcs_catalog_v1.json"
    if atomic_id.startswith("DM-EVENT-"):
        return "atomics/fprime_catalog_v1.json"
    if atomic_id.startswith("DM-CFS-"):
        return "atomics/cfs_catalog_v1.json"
    return "atomics/demo_catalog_v1.json"


def contract(atomic_id: str = "DM-REPLAY-NOOP-1") -> dict:
    with resources.files("darkmatter").joinpath(_catalog_resource(atomic_id)).open("rb") as stream:
        value = json.load(stream)
    if atomic_id == "DM-REPLAY-NOOP-1":
        if (value.get("schema") != 1 or value.get("id") != atomic_id
                or value.get("sparta_subtechnique") != "EX-0001.01"
                or value.get("max_test_command_submissions") != 3):
            raise DarkMatterError("unexpected packaged atomic contract")
        return value
    cases = value.get("atomics", [])
    matches = [item for item in cases if item.get("id") == atomic_id]
    if value.get("schema") != 1 or len(matches) != 1 or len({item.get("id") for item in cases}) != len(cases):
        raise DarkMatterError(f"unknown or invalid atomic: {atomic_id}")
    return matches[0]


def catalog() -> list[dict]:
    with resources.files("darkmatter").joinpath("atomics/demo_catalog_v1.json").open("rb") as stream:
        value = json.load(stream)
    if value.get("schema") != 1:
        raise DarkMatterError("invalid packaged catalog")
    with resources.files("darkmatter").joinpath("atomics/cfs_catalog_v1.json").open("rb") as stream:
        cfs = json.load(stream)
    if cfs.get("schema") != 1:
        raise DarkMatterError("invalid packaged cFS catalog")
    with resources.files("darkmatter").joinpath("atomics/cfs_catalog_v2.json").open("rb") as stream:
        cfs_v2 = json.load(stream)
    if cfs_v2.get("schema") != 1:
        raise DarkMatterError("invalid packaged cFS v2 catalog")
    with resources.files("darkmatter").joinpath("atomics/yamcs_catalog_v1.json").open("rb") as stream:
        yamcs = json.load(stream)
    if yamcs.get("schema") != 1:
        raise DarkMatterError("invalid packaged Yamcs catalog")
    with resources.files("darkmatter").joinpath("atomics/fprime_catalog_v1.json").open("rb") as stream:
        fprime = json.load(stream)
    if fprime.get("schema") != 1:
        raise DarkMatterError("invalid packaged F Prime catalog")
    return [contract("DM-REPLAY-NOOP-1"), *value["atomics"],
            *(contract(item["id"]) for item in cfs["atomics"]),
            *(contract(item["id"]) for item in cfs_v2["atomics"]
              if item["id"] not in {old["id"] for old in cfs["atomics"]}),
            *(contract(item["id"]) for item in yamcs["atomics"]),
            *(contract(item["id"]) for item in fprime["atomics"])]


def contract_bytes(atomic_id: str = "DM-REPLAY-NOOP-1") -> bytes:
    with resources.files("darkmatter").joinpath(_catalog_resource(atomic_id)).open("rb") as stream:
        return stream.read()


@dataclass(frozen=True)
class RunContext:
    output: Path
    workspace: Path
    target: Path | None
    atomic: dict


class TargetAdapter(Protocol):
    api_version: int
    adapter_id: str
    environment: str
    active_target: bool
    capabilities: tuple[str, ...]

    def run(self, context: RunContext) -> dict: ...
    def review(self, context: RunContext, result: dict) -> dict: ...


def adapter_class(adapter_id: str):
    from .adapters import BUILTIN

    if adapter_id in BUILTIN:
        module_name, class_name = BUILTIN[adapter_id].split(":", 1)
        return getattr(importlib.import_module(module_name), class_name)
    matches = [ep for ep in metadata.entry_points(group="darkmatter.adapters") if ep.name == adapter_id]
    if len(matches) != 1:
        raise DarkMatterError(f"unknown or ambiguous adapter: {adapter_id}")
    return matches[0].load()


def adapter_source_sha(adapter) -> str:
    return sha(Path(inspect.getfile(type(adapter))))


def evidence_path(output: Path, name: str) -> Path:
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
        raise DarkMatterError("invalid evidence path")
    candidate = output / path
    if candidate.is_symlink() or not candidate.resolve().is_relative_to(output.resolve(strict=True)):
        raise DarkMatterError("evidence path escapes output")
    return candidate


def _ordinary_output(path: Path) -> Path:
    raw = Path(path).absolute()
    if raw.exists() or any(parent.is_symlink() or parent.is_junction() for parent in raw.parents):
        raise DarkMatterError("output must be a new path with ordinary ancestry")
    raw.parent.mkdir(parents=True, exist_ok=True)
    return raw


def run(adapter_id: str, output: Path, workspace: Path, target: Path | None = None,
        atomic_id: str = "DM-REPLAY-NOOP-1") -> dict:
    atomic = contract(atomic_id)
    output = _ordinary_output(output)
    workspace = Path(workspace).resolve(strict=True)
    target = Path(target).resolve(strict=True) if target is not None else None
    adapter = adapter_class(adapter_id)()
    if not all(hasattr(adapter, name) for name in ("adapter_id", "environment", "active_target", "run", "review")):
        raise DarkMatterError("adapter interface incomplete")
    legacy = adapter_id in {"flatsat-archive", "cfs-sample"} and atomic_id == "DM-REPLAY-NOOP-1"
    if not legacy and (getattr(adapter, "api_version", None) != 1 or not hasattr(adapter, "capabilities")):
        raise DarkMatterError("unsupported adapter API version")
    if adapter.adapter_id != adapter_id:
        raise DarkMatterError("adapter identity mismatch")
    capability = atomic.get("capability")
    if not legacy and capability is not None and capability not in adapter.capabilities:
        raise DarkMatterError(f"adapter lacks required capability: {capability}")
    output.mkdir()
    ctx = RunContext(output, workspace, target, atomic)
    save(output / "atomic.json", atomic)
    if target is not None:
        shutil.copyfile(target, output / "target-input.json")
    invocation = {"schema": 1, "adapter_id": adapter_id, "environment": adapter.environment,
                  "active_target": adapter.active_target, "atomic_sha256": sha(output / "atomic.json"),
                  "adapter_source_sha256": adapter_source_sha(adapter),
                  "workspace": "." if adapter_id == "contained-mission" else str(workspace),
                  "target": str(target) if target else None,
                  "target_input_sha256": sha(output / "target-input.json") if target else None}
    save(output / "invocation.json", invocation)
    try:
        result = adapter.run(ctx)
        if result.get("schema") != 1 or result.get("adapter_id") != adapter_id:
            raise DarkMatterError("adapter returned an unbound result")
        save(output / "result.json", result)
        artifact_names = sorted(path.relative_to(output).as_posix() for path in output.rglob("*")
                                if path.is_file() and path.name not in {"manifest.json", "review.json"})
        artifacts = {}
        for name in artifact_names:
            file = evidence_path(output, name)
            artifacts[name] = {"sha256": sha(file), "bytes": file.stat().st_size}
        manifest = {"schema": 1, "atomic_sha256": sha(output / "atomic.json"),
                    "catalog_sha256": hashlib.sha256(contract_bytes(atomic_id)).hexdigest(),
                    "adapter_id": adapter_id, "environment": adapter.environment,
                    "active_target": adapter.active_target, "artifacts": artifacts}
        save(output / "manifest.json", manifest)
        review = review_run(output, adapter, ctx, persist=True)
        if review["decision"] != "PASS":
            raise DarkMatterError("independent review did not pass")
        return {"output": str(output), "decision": review["decision"], "result": result,
                "review": review}
    except BaseException as exc:
        if not (output / "failure.json").exists():
            save(output / "failure.json", {"schema": 1, "kind": "stopped_no_retry",
                                           "error_type": type(exc).__name__, "error": str(exc)})
        raise


def review_run(output: Path, adapter=None, context: RunContext | None = None,
               *, persist: bool = False) -> dict:
    output = Path(output).resolve(strict=True)
    manifest, invocation, result = (read(output / name) for name in
                                    ("manifest.json", "invocation.json", "result.json"))
    if adapter is None:
        adapter = adapter_class(invocation["adapter_id"])()
    if (getattr(adapter, "api_version", None) != 1
            and invocation["adapter_id"] not in {"flatsat-archive", "cfs-sample"}):
        raise DarkMatterError("unsupported adapter API version")
    if context is None:
        context = RunContext(output, Path(invocation["workspace"]),
                             Path(invocation["target"]) if invocation["target"] else None,
                             read(output / "atomic.json"))
    expected_names = set(manifest["artifacts"])
    actual_names = {p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file()
                    and p.name not in {"manifest.json", "review.json"}}
    checks = {
        "atomic_pin": manifest["atomic_sha256"] == sha(output / "atomic.json")
            and manifest["catalog_sha256"] == hashlib.sha256(contract_bytes(context.atomic["id"])).hexdigest()
            and read(output / "atomic.json") == contract(context.atomic["id"]),
        "artifact_set": expected_names == actual_names,
        "artifact_bytes": all(evidence_path(output, name).is_file()
                              and evidence_path(output, name).stat().st_size == item["bytes"]
                              and sha(evidence_path(output, name)) == item["sha256"]
                              for name, item in manifest["artifacts"].items()),
        "adapter_source_pin": invocation["adapter_source_sha256"] == adapter_source_sha(adapter),
        "adapter_binding": manifest["adapter_id"] == invocation["adapter_id"] == result["adapter_id"]
            == adapter.adapter_id,
        "environment_binding": manifest["environment"] == invocation["environment"]
            == result["environment"] == adapter.environment,
        "contract_binding": result["atomic_id"] == context.atomic["id"]
            and (result.get("sparta_id", result.get("sparta_subtechnique"))
                 == context.atomic.get("sparta_id", context.atomic.get("sparta_subtechnique"))),
    }
    if "target_input_sha256" in invocation:
        checks["target_input_pin"] = (invocation["target_input_sha256"] is None
            or ((output / "target-input.json").is_file()
                and sha(output / "target-input.json") == invocation["target_input_sha256"]))
    adapter_checks = adapter.review(context, result)
    if not isinstance(adapter_checks, dict) or not adapter_checks or any(type(v) is not bool for v in adapter_checks.values()):
        raise DarkMatterError("adapter reviewer returned invalid checks")
    checks.update({f"adapter.{key}": value for key, value in adapter_checks.items()})
    review = {"schema": 1, "decision": "PASS" if all(checks.values()) else "FAIL",
              "checks_passed": sum(checks.values()), "checks_failed": sum(not x for x in checks.values()),
              "checks": checks, "manifest_sha256": sha(output / "manifest.json"),
              "proof_tier": result.get("proof_tier"), "limitations": result.get("limitations", [])}
    if persist:
        save(output / "review.json", review)
    return review
