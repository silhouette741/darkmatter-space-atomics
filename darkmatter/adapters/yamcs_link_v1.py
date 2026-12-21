"""Bounded telemetry-link interruption on the pinned Yamcs simulation example."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from darkmatter.adapters.yamcs_link_review import STAGES, count, review as review_raw
from darkmatter.core import DarkMatterError, RunContext, read, save, sha


class YamcsLinkV1Adapter:
    api_version = 1
    adapter_id = "yamcs-link-v1"
    environment = "isolated_yamcs_simulation_tcp"
    active_target = True
    capabilities = ("ground.telemetry_link_control",)

    def run(self, context: RunContext) -> dict:
        if context.atomic["id"] != "DM-YAMCS-LINK-001" or context.target is None:
            raise DarkMatterError("pinned target and DM-YAMCS-LINK-001 required")
        if sorted(name for _, name in socket.if_nameindex()) != ["lo"]:
            raise DarkMatterError("Yamcs trial requires a loopback-only network namespace")
        target = read(context.target)
        if (target.get("kind") != "darkmatter_yamcs_simulation_target"
                or target.get("target_id") != "yamcs-5.14.3-simulation"):
            raise DarkMatterError("unexpected Yamcs simulation target")
        source = Path(target["source_dir"]).resolve(strict=True)
        git = ["git", "-c", f"safe.directory={source}", "-C", str(source)]
        commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        dirty = subprocess.check_output(git + ["status", "--porcelain", "--ignore-submodules=none"], text=True).strip()
        if (commit != target["source_commit"]
                or commit != "7ef44eb27391c97aa14b963bff4e7bb36a9b64e6"
                or dirty or any(sha(source / name) != expected
                             for name, expected in target["artifacts_sha256"].items())):
            raise DarkMatterError("Yamcs source or build differs from target pin")
        plan = {
            "schema": 1, "experiment_id": "darkmatter-yamcs-link-v1",
            "source_commit": commit, "artifacts_sha256": target["artifacts_sha256"],
            "endpoint": "http://127.0.0.1:8090",
            "stage_names": [name for name, _, _, _ in STAGES],
            "max_post_actions": 3, "wall_time_cap_seconds": 150,
            "hypothesis": "Disabling one sample TM link halts its ground ingress while a second TM link remains active; enabling it restores ingress.",
            "negative_control": "unknown-link disable returns 404 and the primary link continues receiving",
            "stop": "stop on missing baseline, unexpected HTTP status, lost second link, process exit, or wall-time cap",
            "recovery": "re-enable the primary link and require a rising inbound packet count",
            "claim_ceiling": "Yamcs sample TCP link ingress only; no unauthorized action, RF, spacecraft, or operator decision measured",
        }
        save(context.output / "plan.json", plan)
        evidence = context.output / "evidence"
        responses_dir = evidence / "responses"
        responses_dir.mkdir(parents=True)
        timeline: list[dict] = []
        url_base = plan["endpoint"]
        primary = "/api/links/simulator/tm_realtime"
        secondary = "/api/links/simulator/tm2_realtime"
        started = time.monotonic()
        armed = False
        process: subprocess.Popen | None = None

        def fetch(method: str, path: str) -> tuple[int, bytes]:
            request = urllib.request.Request(url_base + path, method=method,
                                             data=b"" if method == "POST" else None,
                                             headers={"Accept": "application/json"})
            try:
                with urllib.request.urlopen(request, timeout=2) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as error:
                return error.code, error.read()

        def contact(name: str, method: str, path: str, expected: int) -> dict:
            if time.monotonic() - started > plan["wall_time_cap_seconds"]:
                raise DarkMatterError("Yamcs wall-time cap exceeded")
            if process is not None and process.poll() is not None:
                raise DarkMatterError("Yamcs exited during trial")
            status, body = fetch(method, path)
            (responses_dir / f"{name}.json").write_bytes(body)
            timeline.append({"name": name, "method": method, "path": path,
                             "status": status, "body_sha256": sha(responses_dir / f"{name}.json"),
                             "monotonic_ns": time.monotonic_ns(),
                             "utc": datetime.now(timezone.utc).isoformat()})
            if status != expected:
                raise DarkMatterError(f"Yamcs {name} returned HTTP {status}, expected {expected}")
            return json.loads(body)

        with tempfile.TemporaryDirectory(prefix="darkmatter-yamcs-data-") as data_dir:
            env = os.environ.copy()
            env["YAMCS_DATA_DIR"] = data_dir
            log_path = evidence / "server.log"
            with log_path.open("wb") as log:
                process = subprocess.Popen(
                    ["mvn", "-o", "-f", str(source / "examples/simulation/pom.xml"), "yamcs:run"],
                    cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=True)
                try:
                    until = time.monotonic() + 100
                    while time.monotonic() < until:
                        if process.poll() is not None:
                            raise DarkMatterError("Yamcs stopped before ready")
                        try:
                            code, raw = fetch("GET", primary)
                            other_code, other_raw = fetch("GET", secondary)
                            if code == other_code == 200:
                                first, other = json.loads(raw), json.loads(other_raw)
                                if (first.get("status") == other.get("status") == "OK"
                                        and count(first) >= 3 and count(other) >= 3):
                                    break
                        except (OSError, ValueError, KeyError):
                            pass
                        time.sleep(0.5)
                    else:
                        raise DarkMatterError("Yamcs sample links did not reach a flowing baseline")
                    baseline1 = contact("baseline1", "GET", primary, 200)
                    time.sleep(3)
                    baseline2 = contact("baseline2", "GET", primary, 200)
                    other_before = contact("other_before", "GET", secondary, 200)
                    if (count(baseline2) <= count(baseline1)
                            or other_before["status"] != "OK"):
                        raise DarkMatterError("Yamcs baseline ingress or second link not flowing")
                    invalid = contact("invalid_disable", "POST",
                                      "/api/links/simulator/no-such-link:disable", 404)
                    if invalid.get("code") != 404:
                        raise DarkMatterError("unknown-link negative control differs")
                    time.sleep(2)
                    after_invalid = contact("after_invalid", "GET", primary, 200)
                    if count(after_invalid) <= count(baseline2):
                        raise DarkMatterError("primary ingress stopped after negative control")
                    disabled_response = contact("disable", "POST", primary + ":disable", 200)
                    armed = True
                    if not disabled_response["disabled"]:
                        raise DarkMatterError("primary link did not disable")
                    time.sleep(2)
                    disabled = contact("disabled", "GET", primary, 200)
                    other_during = contact("other_during", "GET", secondary, 200)
                    if (count(disabled) != count(disabled_response)
                            or count(other_during) <= count(other_before)):
                        raise DarkMatterError("selected interruption or second-link control differs")
                    contact("enable", "POST", primary + ":enable", 200)
                    armed = False
                    time.sleep(3)
                    recovery = contact("recovery", "GET", primary, 200)
                    if (recovery["status"] != "OK"
                            or count(recovery) <= count(disabled)):
                        raise DarkMatterError("Yamcs primary ingress did not recover")
                finally:
                    if armed:
                        try:
                            fetch("POST", primary + ":enable")
                        except OSError:
                            pass
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=12)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=3)
        save(evidence / "timeline.json", {"schema": 1, "stages": timeline})
        responses = {name: read(responses_dir / f"{name}.json")
                     for name, _, _, _ in STAGES}
        counts = {name: count(value) for name, value in responses.items()
                  if name not in {"invalid_disable"}}
        summary = {"schema": 1, "kind": "yamcs_sample_link_trial",
                   "source_commit": commit, "artifacts_sha256": target["artifacts_sha256"],
                   "network_interfaces": [name for _, name in socket.if_nameindex()],
                   "data_in_counts": counts,
                   "post_actions": sum(row["method"] == "POST" for row in timeline),
                   "elapsed_seconds": round(time.monotonic() - started, 3),
                   "server_log_sha256": sha(log_path),
                   "outcome": "GROUND_LINK_INGRESS_INTERRUPTED_AND_RESTORED"}
        save(evidence / "trial-summary.json", summary)
        checks = review_raw(context.output)
        if not all(checks.values()):
            raise DarkMatterError(f"Yamcs witness differs: {[k for k, v in checks.items() if not v]}")
        disable_at = next(row["monotonic_ns"] for row in timeline if row["name"] == "disable")
        recovery_at = next(row["monotonic_ns"] for row in timeline if row["name"] == "recovery")
        return {"schema": 1, "adapter_id": self.adapter_id,
                "atomic_id": context.atomic["id"], "sparta_id": context.atomic["sparta_id"],
                "environment": self.environment, "target_id": target["target_id"],
                "build_sha256": target["artifacts_sha256"]["yamcs-core/target/yamcs-core-5.14.3.jar"],
                "outcome": "OBSERVED", "raw_witness_checks": checks,
                "data_in_counts": counts,
                "observed_recovery_seconds": round((recovery_at - disable_at) / 1e9, 3),
                "restored": True, "new_target_contact": True,
                "proof_tier": "separate_ground_stack_sample_tcp_bounded",
                "limitations": ["The stock example has authentication disabled and the harness used its own link-control API; no authorization boundary was tested.",
                                "REST link counters and server log originate on one Yamcs host; no external operator view was measured.",
                                "The target is a contained TCP simulation, not a spacecraft or RF link."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        checks = review_raw(context.output)
        target = read(context.output / "target-input.json")
        timeline = read(context.output / "evidence/timeline.json")["stages"]
        disable_at = next(row["monotonic_ns"] for row in timeline if row["name"] == "disable")
        recovery_at = next(row["monotonic_ns"] for row in timeline if row["name"] == "recovery")
        return {
            "raw_witness": all(checks.values()) and checks == result["raw_witness_checks"],
            "target_pin": (target["target_id"] == result["target_id"]
                           and target["artifacts_sha256"]["yamcs-core/target/yamcs-core-5.14.3.jar"]
                           == result["build_sha256"]),
            "effect": result["data_in_counts"] == read(context.output / "evidence/trial-summary.json")["data_in_counts"],
            "recovery": result["restored"] is True
                and result["observed_recovery_seconds"]
                == round((recovery_at - disable_at) / 1e9, 3),
            "scope": result["outcome"] == "OBSERVED" and result["new_target_contact"] is True,
        }
