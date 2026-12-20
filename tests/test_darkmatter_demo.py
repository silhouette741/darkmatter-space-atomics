"""End-to-end demo campaign and evidence tamper checks."""

import json
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from darkmatter.cli import demo, main, review_campaign
from darkmatter.core import catalog


class DarkMatterDemoTests(unittest.TestCase):
    def test_catalog_is_distinct_and_campaign_reviews(self):
        cases = [item for item in catalog() if item.get("case")]
        self.assertGreaterEqual(len(cases), 30)
        self.assertEqual(len({item["case"] for item in cases}), len(cases))
        self.assertGreaterEqual(len({item["category"] for item in cases}), 8)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "campaign"
            outcome = demo(path, [], [])
            self.assertEqual(outcome["executed"], len(cases))
            saved_review = (path / "runs" / cases[0]["id"] / "review.json").read_bytes()
            self.assertEqual(review_campaign(path)["decision"], "PASS")
            self.assertEqual((path / "runs" / cases[0]["id"] / "review.json").read_bytes(), saved_review)
            trace = path / "runs" / cases[0]["id"] / "evidence" / "trace.json"
            record = json.loads(trace.read_text(encoding="utf-8"))
            record["probe_final"]["tc_count"] += 1
            trace.write_text(json.dumps(record), encoding="utf-8")
            self.assertEqual(review_campaign(path)["decision"], "FAIL")
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["review", str(path)]), 1)
            self.assertEqual(json.loads(output.getvalue())["decision"], "FAIL")
            self.assertEqual((path / "runs" / cases[0]["id"] / "review.json").read_bytes(), saved_review)


if __name__ == "__main__":
    unittest.main()
