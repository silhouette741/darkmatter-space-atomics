"""Verify the published Yamcs ground-stack bundle and its effect assertions."""

import shutil
import tempfile
import unittest
from pathlib import Path

from darkmatter.core import read, review_run, save


class YamcsEvidenceTests(unittest.TestCase):
    def test_published_bundle_and_altered_disabled_counter(self):
        source = (Path(__file__).resolve().parents[1]
                  / "examples/evidence/yamcs-link-derivative")
        saved = (source / "review.json").read_bytes()
        self.assertEqual(review_run(source)["decision"], "PASS")
        self.assertEqual((source / "review.json").read_bytes(), saved)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "bundle"
            shutil.copytree(source, target)
            response = target / "evidence/responses/disabled.json"
            value = read(response)
            value["dataInCount"] = str(int(value["dataInCount"]) + 1)
            save(response, value)
            review = review_run(target)
            self.assertEqual(review["decision"], "FAIL")
            self.assertFalse(review["checks"]["adapter.raw_witness"])


if __name__ == "__main__":
    unittest.main()
