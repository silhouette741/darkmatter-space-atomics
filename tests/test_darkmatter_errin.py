"""Verify the published sample-stack bundle and detect altered raw events."""

import shutil
import tempfile
import unittest
from pathlib import Path

from darkmatter.core import review_run


class ErroneousInputEvidenceTests(unittest.TestCase):
    def test_published_bundle_and_altered_log(self):
        source = (Path(__file__).resolve().parents[1] / "examples/evidence/cfs-errin-derivative")
        saved = (source / "review.json").read_bytes()
        self.assertEqual(review_run(source)["decision"], "PASS")
        self.assertEqual((source / "review.json").read_bytes(), saved)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "bundle"
            shutil.copytree(source, target)
            log = target / "evidence/bad_length.cfs.log"
            log.write_bytes(log.read_bytes() + b"\nALTERED\n")
            checks = review_run(target)
            self.assertEqual(checks["decision"], "FAIL")
            self.assertFalse(checks["checks"]["artifact_bytes"])


if __name__ == "__main__":
    unittest.main()
