"""Import and independently review the owned FlatSat's existing replay run."""

from __future__ import annotations

import binascii
import hashlib
import json
import shutil
from pathlib import Path

from darkmatter.core import DarkMatterError, RunContext, read, sha


def _seal(value: dict) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _frame_ok(data: bytes) -> bool:
    return (len(data) == 13 and data[0:2] == bytes.fromhex("1820")
            and binascii.crc_hqx(data[:-2], 0xffff) == int.from_bytes(data[-2:], "big"))


def review_flat_bytes(folder: Path, result: dict) -> dict[str, bool]:
    report = read(folder / "report.json")
    sealed = dict(report)
    seal = sealed.pop("report_seal", {})
    artifacts = report["artifacts"]
    a = bytes.fromhex((folder / "frame_A.hex").read_text().strip())
    c = bytes.fromhex((folder / "frame_C.hex").read_text().strip())
    snaps = [read(folder / name) for name in ("snapshot_baseline.json", "snapshot_after_A_initial.json",
                                                "snapshot_after_B_replay_identical.json",
                                                "snapshot_after_C_seq_bumped.json", "snapshot_after.json")]
    tx = [read(folder / name) for name in ("tx_A_initial.json", "tx_B_replay_identical.json", "tx_C_seq_bumped.json")]
    shell = [json.loads(line) for line in (folder / "shell_log.jsonl").read_text().splitlines() if line.strip()]
    intents = [row for row in shell if row.get("event") == "tx_intent"]
    receipts = [row for row in shell if row.get("event") == "tx"]
    counts = [row["parsed"]["flight"]["tc_count"] for row in snaps]
    errors = [row["parsed"]["flight"]["error_count"] for row in snaps]
    difficulties = [row["parsed"]["difficulty"] for row in snaps]
    rx = [[line["line"].split(" | ", 1)[0].removeprefix("RX: ").lower()
           for line in row["rx_during_dance"] if line["line"].startswith("RX: ")]
          for row in tx]
    checks = {
        "report_seal": seal.get("sha256") == _seal(sealed),
        "artifact_hashes": len(artifacts) == 11 and all(
            (folder / item["name"]).is_file() and (folder / item["name"]).stat().st_size == item["bytes"]
            and sha(folder / item["name"]) == item["sha256"] for item in artifacts),
        "target_and_firmware": report["device"]["serial_number"] == "5034363432350008"
            and report["firmware_pin"]["match"] is True
            and report["environment"]["source_provenance_start"] == report["environment"]["source_provenance_end"],
        "original_atomic": report["atomic"]["id"] == "EX-0001-2-OBS"
            and report["run"]["verdict"] == "PASS"
            and {entry["id"] for entry in report["atomic"]["sparta"]["secondary"]} >= {"EX-0001.01"},
        "three_actions": report["action_budget"]["rf_submissions_reserved"] == 3
            and len(intents) == len(receipts) == 3,
        "exact_duplicate_and_new_sequence": _frame_ok(a) and _frame_ok(c) and a != c
            and [row["hex"] for row in intents] == [a.hex(), a.hex(), c.hex()]
            and [row["hex"] for row in receipts] == [a.hex(), a.hex(), c.hex()],
        "radio0_raw_observation": a.hex() in rx[0] and a.hex() in rx[1] and c.hex() in rx[2],
        "flight_processing_witness": len(counts) == 5
            and [counts[i + 1] - counts[i] for i in range(3)] == [1, 1, 1]
            and counts[4] == counts[3] and errors == [errors[0]] * 5,
        "restored_nominal": difficulties == [0, 3, 3, 3, 0]
            and all(snap["parsed"]["flight"]["flight"] == "nominal" for snap in snaps)
            and report["measurements"]["state_drift_clean"] is True,
        "result_binding": result["report_sha256"] == sha(folder / "report.json")
            and result["processed_deltas"] == [1, 1, 1]
            and result["exact_replay"] is True and result["restored"] is True,
    }
    if (folder / "contact-result.json").exists():
        contact = read(folder / "contact-result.json")
        gate = read(folder / "contact-gate.json")
        steps = [step for step in contact["steps"] if step["atomic"] == "EX-0001-2-OBS"]
        checks["archived_contact_gate"] = (len(steps) == 1 and steps[0]["report_sha256"] == sha(folder / "report.json")
                                            and gate["decision"] == "GATE_PASS" and gate["checks_failed"] == 0)
    return checks


class FlatSatArchiveAdapter:
    adapter_id = "flatsat-archive"
    environment = "archived_flat_sat_hardware"
    active_target = False

    def run(self, context: RunContext) -> dict:
        if context.target is not None:
            raise DarkMatterError("archive adapter takes no live target")
        source = context.workspace / "work/live-confirm-2026-12-20/runs/EX-0001-2-OBS"
        reports = list(source.glob("*/report.json"))
        if len(reports) != 1:
            raise DarkMatterError("exactly one preserved FlatSat replay report required")
        folder = reports[0].parent
        evidence = context.output / "evidence"
        evidence.mkdir()
        for path in folder.iterdir():
            if not path.is_file() or path.is_symlink():
                raise DarkMatterError("unexpected archived run artifact")
            shutil.copyfile(path, evidence / path.name)
        contact = context.workspace / "work/live-confirm-2026-12-20"
        shutil.copyfile(contact / "contact-result.json", evidence / "contact-result.json")
        shutil.copyfile(contact / "gate.json", evidence / "contact-gate.json")
        report = read(evidence / "report.json")
        snapshots = [read(evidence / name) for name in ("snapshot_baseline.json", "snapshot_after_A_initial.json",
                                                       "snapshot_after_B_replay_identical.json",
                                                       "snapshot_after_C_seq_bumped.json")]
        counts = [row["parsed"]["flight"]["tc_count"] for row in snapshots]
        return {"schema": 1, "adapter_id": self.adapter_id, "environment": self.environment,
                "atomic_id": context.atomic["id"], "sparta_subtechnique": context.atomic["sparta_subtechnique"],
                "target_id": "5034363432350008", "build": report["firmware_pin"]["expected"],
                "report_sha256": sha(evidence / "report.json"),
                "processed_deltas": [counts[i + 1] - counts[i] for i in range(3)],
                "exact_replay": (evidence / "frame_A.hex").read_text().strip() ==
                    [json.loads(line)["hex"] for line in (evidence / "shell_log.jsonl").read_text().splitlines()
                     if json.loads(line).get("event") == "tx_intent"][1],
                "restored": report["measurements"]["state_drift_clean"] is True,
                "proof_tier": "archived_flat_sat_hardware_bounded",
                "new_target_contact": False,
                "limitations": ["Archived owned-board run; no new board contact.",
                                "Same-board Radio1-to-Radio0 witness, not an external ground station.",
                                "Vendor protected mode is not assessed as CCSDS SDLS."]}

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        return review_flat_bytes(context.output / "evidence", result)
