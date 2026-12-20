"""Exercise the installed external adapter and same-target build comparison."""

import tempfile
import unittest
from pathlib import Path

from darkmatter.cli import compare
from darkmatter.core import DarkMatterError, run
from darkmatter.profiles import create_profile, validate_profile


class AdapterWorkflowTests(unittest.TestCase):
    def test_profile_capabilities_and_build_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            view = create_profile(root / "view.json", "cfs-view-v2", "sample", "build-a")
            self.assertEqual(view["capabilities"], ["telemetry.route"])
            self.assertEqual(validate_profile(root / "view.json"), view)
            for build in ("build-a", "build-b"):
                profile = root / f"{build}.json"
                create_profile(profile, "template-fixture", "same-target", build)
                run("template-fixture", root / build, root, profile, "DM-SIM-001")
            report = compare(root / "build-a", root / "build-b", root / "comparison.json")
            self.assertEqual(report["comparison_type"], "builds")
            self.assertEqual(report["observed_differences"], {})
            self.assertEqual([x["build_id"] for x in report["targets"]], ["build-a", "build-b"])
            with self.assertRaises(DarkMatterError):
                compare(root / "build-a", root / "build-a", root / "invalid.json")


if __name__ == "__main__":
    unittest.main()
