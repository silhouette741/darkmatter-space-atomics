"""Verify the published sample-stack telemetry bundle and tamper detection."""

import shutil
import tempfile
import unittest
from pathlib import Path

from darkmatter.core import review_run


@unittest.skipUnless(shutil.which("tshark"), "tshark required to parse saved ingress pcap")
class SelectedTelemetryEvidenceTests(unittest.TestCase):
    def test_published_bundle_and_altered_collector(self):
        source = (Path(__file__).resolve().parents[1]
                  / "examples/evidence/cfs-selected-tm-derivative")
        saved = (source / "review.json").read_bytes()
        self.assertEqual(review_run(source)["decision"], "PASS")
        self.assertEqual((source / "review.json").read_bytes(), saved)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "bundle"
            shutil.copytree(source, target)
            collector = target / "evidence/collector.json"
            collector.write_bytes(collector.read_bytes() + b"\n")
            checks = review_run(target)
            self.assertEqual(checks["decision"], "FAIL")
            self.assertFalse(checks["checks"]["artifact_bytes"])


if __name__ == "__main__":
    unittest.main()
