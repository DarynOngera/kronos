import gzip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import archive.prepare as prepare


class ArchivePrepareTests(unittest.TestCase):
    def test_prepare_publishes_complete_output_and_final_manifest_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "raw" / "nvd" / "snapshot"
            raw.mkdir(parents=True)
            source = raw / "feed.json.gz"
            with gzip.open(source, "wb") as output:
                output.write(b'{"items": []}')
            staging = root / "staging"
            manifest = root / "metadata" / "derived.jsonl"
            with patch.object(prepare, "ROOT", root), \
                 patch.object(prepare, "RAW", root / "raw"), \
                 patch.object(prepare, "STAGING", staging), \
                 patch.object(prepare, "MANIFEST", manifest), \
                 patch.object(prepare, "SOURCES", [("nvd", "feed.json.gz", "gzip")]):
                prepare.main()
                output = staging / "nvd" / "snapshot" / "feed.json"
                self.assertEqual(output.read_bytes(), b'{"items": []}')
                lines = [__import__("json").loads(line) for line in manifest.read_text().splitlines()]
                self.assertEqual(lines[0]["derived_file"], "staging/nvd/snapshot/feed.json")
                count = len(lines)
                prepare.main()
                self.assertEqual(len(manifest.read_text().splitlines()), count)


if __name__ == "__main__":
    unittest.main()
