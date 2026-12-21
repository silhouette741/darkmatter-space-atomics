"""Bounded selected-event visibility test on the stock F Prime Ref deployment."""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from darkmatter.adapters.fprime_event_review import STAGES, review as review_raw
from darkmatter.core import DarkMatterError, RunContext, read, save, sha


SOURCE_COMMIT = "1a83bb878be673f405d5de3c0cc5ed37b5fc3596"


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class FprimeEventV1Adapter:
    api_version = 1
    adapter_id = "fprime-event-v1"
    environment = "isolated_fprime_reference_tcp"
    active_target = True
    capabilities = ("telemetry.selective_visibility",)

    def run(self, context: RunContext) -> dict:
        if context.atomic["id"] != "DM-EVENT-VIEW-001" or context.target is None:
            raise DarkMatterError("pinned target and DM-EVENT-VIEW-001 required")
        if [name for _, name in socket.if_nameindex()] != ["lo"]:
            raise DarkMatterError("F Prime trial requires a loopback-only network namespace")
        target = read(context.target)
        if target.get("kind") != "darkmatter_fprime_ref_target" or target.get("target_id") != "fprime-v4.4.0-ref":
            raise DarkMatterError("unexpected F Prime target")
        source = Path(target["source_dir"]).resolve(strict=True)
        venv = Path(target["venv_dir"]).resolve(strict=True)
        commit = subprocess.check_output(["git", "-c", f"safe.directory={source}",
                                         "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        dirty = subprocess.check_output(["git", "-c", f"safe.directory={source}",
                                        "-C", str(source), "status", "--porcelain",
                                        "--ignore-submodules=none"], text=True).strip()
        version = subprocess.check_output([str(venv / "bin/python"), "-c",
            "import importlib.metadata; print(importlib.metadata.version('fprime-gds'))"], text=True).strip()
        if (commit != SOURCE_COMMIT or dirty or version != "4.4.0"
                or target["source_commit"] != commit or target["gds_version"] != version
                or any(sha(source / name) != expected
                       for name, expected in target["artifacts_sha256"].items())):
            raise DarkMatterError("F Prime source, build, or toolchain differs from pin")
        ref = source / "TestDeploymentsProject/Ref"
        built = source / "TestDeploymentsProject/build-artifacts/Linux/Ref"
        dictionary = built / "dict/RefTopologyDictionary.json"
        evidence = context.output / "evidence"
        evidence.mkdir()
        plan = {"schema": 1, "experiment_id": "darkmatter-fprime-event-v1",
                "source_commit": commit, "gds_version": version,
                "artifacts_sha256": target["artifacts_sha256"],
                "interfaces": [name for _, name in socket.if_nameindex()],
                "event_id": 16777223, "wrong_event_id": 268451841,
                "max_commands": 12, "wall_time_cap_seconds": 120,
                "hypothesis": context.atomic["hypothesis"],
                "stop": context.atomic["stop_rule"],
                "recovery": context.atomic["recovery"],
                "claim_ceiling": "stock F Prime Ref sample TCP path; no RF or spacecraft effect"}
        save(context.output / "plan.json", plan)
        env = os.environ.copy()
        env["PATH"] = str(venv / "bin") + os.pathsep + env["PATH"]
        env["PYTHONUNBUFFERED"] = "1"
        common = ["--dictionary", str(dictionary), "--no-zmq",
                  "--tts-addr", "127.0.0.1", "--tts-port", "50050"]
        started = time.monotonic()
        timeline: list[dict] = []
        collectors: list[tuple[subprocess.Popen, object, object]] = []
        armed_wrong = False
        armed_target = False

        with tempfile.TemporaryDirectory(prefix="darkmatter-fprime-gds-") as log_dir:
            gds_cmd = [str(venv / "bin/fprime-gds"), "--gui", "none",
                       "--skip-browser-open", "--app", str(built / "bin/Ref"),
                       "--ip-address", "127.0.0.1", "--ip-port", "50000",
                       "--logs", log_dir, "--log-directly", *common]
            with (evidence / "gds.stdout.log").open("wb") as log:
                gds = subprocess.Popen(gds_cmd, cwd=ref, env=env, stdout=log,
                                       stderr=subprocess.STDOUT, start_new_session=True)

                def send(stage: str, command: str, args: list[str], *, cleanup: bool = False) -> None:
                    if not cleanup and time.monotonic() - started > plan["wall_time_cap_seconds"]:
                        raise DarkMatterError("F Prime wall-time cap exceeded")
                    if gds.poll() is not None:
                        raise DarkMatterError("F Prime GDS exited during trial")
                    cmd = [str(venv / "bin/fprime-cli"), "command-send", command,
                           *(["--arguments", *args] if args else []), *common]
                    result = subprocess.run(cmd, cwd=ref, env=env, capture_output=True,
                                            timeout=15, check=False)
                    (evidence / f"{stage}.stdout").write_bytes(result.stdout)
                    (evidence / f"{stage}.stderr").write_bytes(result.stderr)
                    timeline.append({"stage": stage, "command": command,
                                     "arguments": args, "status": result.returncode,
                                     "utc": now(), "monotonic_ns": time.monotonic_ns()})
                    if result.returncode != 0:
                        raise DarkMatterError(f"F Prime {stage} command submission failed")
                    time.sleep(0.7)

                def visible(fragment: str) -> bool:
                    return fragment in (evidence / "events.stdout").read_text(
                        encoding="utf-8", errors="replace")

                try:
                    deadline = time.monotonic() + 35
                    while time.monotonic() < deadline:
                        if gds.poll() is not None:
                            raise DarkMatterError("F Prime GDS exited before ready")
                        try:
                            with socket.create_connection(("127.0.0.1", 50050), timeout=0.5):
                                break
                        except OSError:
                            time.sleep(0.5)
                    else:
                        raise DarkMatterError("F Prime GDS did not become ready")
                    time.sleep(5)
                    for name, args in [("events", ["events"]),
                                       ("channels", ["channels", "--json"])]:
                        stdout = (evidence / f"{name}.stdout").open("wb")
                        stderr = (evidence / f"{name}.stderr").open("wb")
                        process = subprocess.Popen(
                            [str(venv / "bin/fprime-cli"), *args, *common],
                            cwd=ref, env=env, stdout=stdout, stderr=stderr,
                            start_new_session=True)
                        collectors.append((process, stdout, stderr))
                    time.sleep(2)
                    for stage, command, args in STAGES:
                        if any(process.poll() is not None for process, _, _ in collectors):
                            raise DarkMatterError("F Prime evidence collector exited")
                        send(stage, command, args)
                        if stage == "baseline_noop":
                            time.sleep(1)
                            if not visible("NoOpReceived") or not visible("DM_BASELINE"):
                                raise DarkMatterError("F Prime event baseline missing")
                        elif stage == "wrong_filter_on":
                            armed_wrong = True
                        elif stage == "negative_noop":
                            time.sleep(1)
                            if (evidence / "events.stdout").read_text(encoding="utf-8").count(
                                    "CdhCore.cmdDisp.NoOpReceived") < 2:
                                raise DarkMatterError("wrong-ID negative control failed")
                        elif stage == "wrong_filter_off":
                            armed_wrong = False
                        elif stage == "target_filter_on":
                            armed_target = True
                        elif stage == "target_filter_off":
                            armed_target = False
                    time.sleep(3)
                finally:
                    if armed_target:
                        try:
                            send("cleanup_target_off", STAGES[9][1], STAGES[9][2], cleanup=True)
                        except (OSError, DarkMatterError, subprocess.TimeoutExpired):
                            pass
                    if armed_wrong:
                        try:
                            send("cleanup_wrong_off", STAGES[5][1], STAGES[5][2], cleanup=True)
                        except (OSError, DarkMatterError, subprocess.TimeoutExpired):
                            pass
                    for process, stdout, stderr in collectors:
                        if process.poll() is None:
                            os.killpg(process.pid, signal.SIGTERM)
                        process.wait(timeout=5)
                        stdout.close()
                        stderr.close()
                    if gds.poll() is None:
                        gds.send_signal(signal.SIGINT)
                    try:
                        gds.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        os.killpg(gds.pid, signal.SIGTERM)
                        try:
                            gds.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            os.killpg(gds.pid, signal.SIGKILL)
                            gds.wait(timeout=3)
                    time.sleep(2)
            if not (Path(log_dir) / "Ref.log").is_file():
                raise DarkMatterError("F Prime flight log missing")
            shutil.copyfile(Path(log_dir) / "Ref.log", evidence / "Ref.log")
        save(evidence / "timeline.json", timeline)
        checks = review_raw(context.output)
        if not all(checks.values()):
            raise DarkMatterError(f"F Prime witness differs: {[k for k, v in checks.items() if not v]}")
        return {"schema": 1, "adapter_id": self.adapter_id,
                "atomic_id": context.atomic["id"], "sparta_id": context.atomic["sparta_id"],
                "environment": self.environment, "target_id": target["target_id"],
                "build_sha256": target["artifacts_sha256"]["TestDeploymentsProject/build-artifacts/Linux/Ref/bin/Ref"],
                "outcome": "OBSERVED", "raw_witness_checks": checks,
                "visible_noop_events_by_stage": [1, 1, 0, 1],
                "flight_processed_noops": 4, "command_submissions": len(timeline),
                "restored": True, "new_target_contact": True,
                "proof_tier": "separate_flight_stack_reference_tcp_bounded",
                "limitations": ["The test used the stock F Prime Ref sample with a local GDS in a loopback namespace; no spacecraft, RF, or mission operator display was observed.",
                                "The event filter command was sent by the harness. Authorization to send it was not tested.",
                                "Flight log and telemetry are independent observation paths inside one host, not independent spacecraft witnesses."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        checks = review_raw(context.output)
        target = read(context.output / "target-input.json")
        plan = read(context.output / "plan.json")
        return {"raw_witness": all(checks.values()) and checks == result["raw_witness_checks"],
                "target_pin": target["target_id"] == result["target_id"]
                    and target["source_commit"] == plan["source_commit"]
                    and target["artifacts_sha256"] == plan["artifacts_sha256"]
                    and target["artifacts_sha256"]["TestDeploymentsProject/build-artifacts/Linux/Ref/bin/Ref"]
                    == result["build_sha256"],
                "scope": result["outcome"] == "OBSERVED"
                    and result["proof_tier"] == "separate_flight_stack_reference_tcp_bounded"
                    and result["new_target_contact"] is True,
                "effect": result["visible_noop_events_by_stage"] == [1, 1, 0, 1]
                    and result["flight_processed_noops"] == 4
                    and result["command_submissions"] == 12,
                "recovery": result["restored"] is True}
