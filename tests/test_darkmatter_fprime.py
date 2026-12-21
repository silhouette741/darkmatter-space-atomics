"""Verify the published F Prime flight-stack witness and a forged event."""

import shutil
import tempfile
import unittest
from pathlib import Path

from darkmatter.core import read, review_run, save, sha


class FprimeEvidenceTests(unittest.TestCase):
    def test_published_bundle_and_forged_probe_event(self):
        source = (Path(__file__).resolve().parents[1]
                  / "examples/evidence/fprime-event-derivative")
        saved = (source / "review.json").read_bytes()
        self.assertEqual(review_run(source)["decision"], "PASS")
        self.assertEqual((source / "review.json").read_bytes(), saved)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "bundle"
            shutil.copytree(source, target)
            stream = target / "evidence/events.stdout"
            lines = stream.read_text(encoding="utf-8").splitlines()
            marker = next(line for line in lines if "DM_PROBE" in line)
            forged = marker.replace("CdhCore.cmdDisp.NoOpStringReceived (16777224)",
                                    "CdhCore.cmdDisp.NoOpReceived (16777223)")
            forged = forged.replace("Received a NO-OP string=DM_PROBE",
                                    "Received a NO-OP command")
            self.assertNotEqual(forged, marker)
            lines.insert(lines.index(marker) + 1, forged)
            stream.write_text("\n".join(lines) + "\n", encoding="utf-8")
            manifest_path = target / "manifest.json"
            manifest = read(manifest_path)
            entry = manifest["artifacts"]["evidence/events.stdout"]
            entry["bytes"] = stream.stat().st_size
            entry["sha256"] = sha(stream)
            save(manifest_path, manifest)
            review = review_run(target)
            self.assertEqual(review["decision"], "FAIL")
            self.assertTrue(review["checks"]["artifact_bytes"])
            self.assertFalse(review["checks"]["adapter.raw_witness"])


if __name__ == "__main__":
    unittest.main()
