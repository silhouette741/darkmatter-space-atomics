"""Verify the published sample-stack telemetry bundle and tamper detection."""

import shutil
import tempfile
import unittest
from pathlib import Path

from darkmatter.core import review_run
from darkmatter.adapters.pcapng_udp import read_udp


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

    def test_strict_pcap_reader_rejects_block_length_change(self):
        source = (Path(__file__).resolve().parents[1]
                  / "examples/evidence/cfs-selected-tm-derivative/evidence/ingress.pcapng")
        self.assertEqual(len(read_udp(source)), 11)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "altered.pcapng"
            raw = bytearray(source.read_bytes())
            raw[4] ^= 1
            target.write_bytes(raw)
            with self.assertRaises(ValueError):
                read_udp(target)


if __name__ == "__main__":
    unittest.main()
