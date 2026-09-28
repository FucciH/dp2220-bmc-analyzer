import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from bmc_analyzer.archive import discover_bundles, materialize_input


class ArchiveTests(unittest.TestCase):
    def test_directory_containing_multiple_archives(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "cluster"
            source.mkdir()
            archive_path = source / "node01.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                payloads = {
                    "NODE01/Components/system_info.txt": b"System Info\n",
                    "NODE01/Runtime/ipmi_dump/sensor.txt": b"ipmitool sensor list\n",
                }
                for name, payload in payloads.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))

            with materialize_input(source) as materialized:
                roots, warnings = materialized
                bundles = [bundle for root in roots for bundle in discover_bundles(root)]
                self.assertEqual(warnings, [])
                self.assertEqual(len(bundles), 1)
                self.assertEqual(bundles[0].name, "NODE01")


if __name__ == "__main__":
    unittest.main()
