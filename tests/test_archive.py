import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from bmc_analyzer.archive import discover_bundles, materialize_input, _safe_member, _external_extractor
from bmc_analyzer.cli import analyze


class ArchiveTests(unittest.TestCase):
    def test_document_only_archive_has_actionable_error(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'document-only.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('folder/故障分析.pptx', b'placeholder document')
            with self.assertRaisesRegex(RuntimeError, '故障分析.pptx') as context:
                analyze(path, Path(temp) / 'reports')
            self.assertIn('不能替代原始 BMC 日志', str(context.exception))

    def test_windows_absolute_and_traversal_paths_are_rejected(self):
        for name in ['C:/outside.txt', 'C:outside.txt', '//server/share/a', '../a', 'dir/../../a', '/a']:
            self.assertFalse(_safe_member(name), name)
        self.assertTrue(_safe_member('folder/中文日志.txt'))

    def test_windows_7zip_default_install_path(self):
        native_path = type(Path('/'))
        expected = str(native_path('/programs') / '7-Zip' / '7z.exe')
        with patch('bmc_analyzer.archive.os.name', 'nt'), patch('bmc_analyzer.archive.shutil.which', return_value=None), patch('bmc_analyzer.archive.os.environ', {'ProgramFiles': '/programs'}), patch('bmc_analyzer.archive.Path', native_path), patch.object(native_path, 'is_file', return_value=True):
            self.assertEqual(_external_extractor(), [expected])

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
