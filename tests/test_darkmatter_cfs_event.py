"""Verify cFS selected-event evidence, shared semantics, and raw-witness checks."""

import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

from darkmatter.adapters.cfs_event_review import seal
from darkmatter.cli import compare
from darkmatter.core import read, review_run, save, sha


ROOT = Path(__file__).resolve().parents[1] / "examples/evidence"


class CfsEventEvidenceTests(unittest.TestCase):
    def test_published_bundle_and_cross_stack_comparison(self):
        cfs = ROOT / "cfs-event-derivative"
        fprime = ROOT / "fprime-event-derivative"
        saved = (cfs / "review.json").read_bytes()
        self.assertEqual(review_run(cfs)["decision"], "PASS")
        self.assertEqual((cfs / "review.json").read_bytes(), saved)
        self.assertEqual(review_run(fprime)["decision"], "PASS")
        with tempfile.TemporaryDirectory() as temp:
            value = compare(cfs, fprime, Path(temp) / "comparison.json")
            self.assertEqual(value["atomic_id"], "DM-EVENT-VIEW-001")
            self.assertEqual(value["comparison_type"], "targets")
            self.assertEqual(value["shared_effect_pattern"], [1, 1, 0, 1])
            self.assertEqual(value["observed_differences"]["processed_noop_count"], [5, 4])
            self.assertEqual({row["adapter_id"] for row in value["targets"]},
                             {"cfs-event-v1", "fprime-event-v1"})

    def test_forged_downlink_fails_after_resealing_hashes(self):
        source = ROOT / "cfs-event-derivative"
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "bundle"
            shutil.copytree(source, target)
            collector_path = target / "evidence/collector.json"
            rows = read(collector_path)
            row = next(row for row in rows if b"SAMPLE: NOOP command" in bytes.fromhex(row["hex"]))
            altered = bytes.fromhex(row["hex"]).replace(b"SAMPLE:", b"SAMPLe:")
            row["hex"] = altered.hex()
            row["sha256"] = hashlib.sha256(altered).hexdigest()
            save(collector_path, rows)
            result_path = target / "evidence/run-result.json"
            result = read(result_path)
            result["collector_sha256"] = sha(collector_path)
            result.pop("report_seal")
            result["report_seal"] = {"sha256": seal(result)}
            save(result_path, result)
            capture_path = target / "evidence/capture-manifest.json"
            capture = read(capture_path)
            capture["trial_result_sha256"] = sha(result_path)
            capture.pop("report_seal")
            capture["report_seal"] = {"sha256": seal(capture)}
            save(capture_path, capture)
            manifest_path = target / "manifest.json"
            manifest = read(manifest_path)
            for name in ("evidence/collector.json", "evidence/run-result.json",
                         "evidence/capture-manifest.json"):
                path = target / name
                manifest["artifacts"][name] = {"sha256": sha(path), "bytes": path.stat().st_size}
            save(manifest_path, manifest)
            review = review_run(target)
            self.assertEqual(review["decision"], "FAIL")
            self.assertTrue(review["checks"]["artifact_bytes"])
            self.assertFalse(review["checks"]["adapter.raw_witness"])


if __name__ == "__main__":
    unittest.main()
