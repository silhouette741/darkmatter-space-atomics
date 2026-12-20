"""Small mission-owned target profile format for external adapters."""

from __future__ import annotations

from pathlib import Path

from .core import DarkMatterError, adapter_class, read, save


def create_profile(output: Path, adapter_id: str, target_id: str | None = None,
                   build_id: str | None = None) -> dict:
    if output.exists():
        raise DarkMatterError("profile output must be new")
    adapter = adapter_class(adapter_id)()
    if getattr(adapter, "api_version", None) != 1 or not getattr(adapter, "capabilities", None):
        raise DarkMatterError("target adapter does not declare API version 1 capabilities")
    value = {"schema": 1, "adapter_api": 1, "adapter_id": adapter_id,
             "target_id": target_id or "replace-with-local-target-id",
             "build_id": build_id or "replace-with-build-digest",
             "capabilities": sorted(set(adapter.capabilities)),
             "configuration": {"local_endpoint": "replace-with-local-fixture"},
             "observer": {"kind": "independent-local-observer", "source": "replace-with-observer"}}
    output.parent.mkdir(parents=True, exist_ok=True)
    save(output, value)
    return value


def validate_profile(path: Path) -> dict:
    value = read(path)
    if (value.get("schema") != 1 or value.get("adapter_api") != 1
            or not all(isinstance(value.get(key), str) and value[key].strip()
                       and not value[key].startswith("replace-")
                       for key in ("adapter_id", "target_id", "build_id"))
            or not isinstance(value.get("capabilities"), list)
            or not value["capabilities"]
            or len(value["capabilities"]) != len(set(value["capabilities"]))):
        raise DarkMatterError("target profile is incomplete or invalid")
    cls = adapter_class(value["adapter_id"])
    adapter = cls()
    if getattr(adapter, "api_version", None) != 1:
        raise DarkMatterError("target adapter does not implement API version 1")
    unsupported = set(value["capabilities"]) - set(adapter.capabilities)
    if unsupported:
        raise DarkMatterError(f"adapter lacks profile capabilities: {sorted(unsupported)}")
    if not isinstance(value.get("configuration"), dict) or not isinstance(value.get("observer"), dict):
        raise DarkMatterError("target profile configuration or observer is missing")
    return value
