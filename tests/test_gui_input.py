import tempfile
import tkinter
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from bmc_analyzer.gui_input import dropped_path, output_base, validated_source
from bmc_analyzer.gui import AnalyzerApp


class GUIInputTests(unittest.TestCase):
    def test_drop_tcl_list_handles_spaces_unicode_braces(self):
        tcl = tkinter.Tcl()
        with tempfile.TemporaryDirectory() as temp:
            for name in ["中文 日志.zip", "space {braces}.tar.gz"]:
                p = Path(temp) / name
                p.touch()
                encoded = tcl.call('format', '%s', tcl.call('list', str(p)))
                self.assertEqual(dropped_path(encoded, tcl.splitlist), p.resolve())

    def test_folder_and_multiple_drop(self):
        tcl = tkinter.Tcl()
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(dropped_path(tcl.call('list', temp), tcl.splitlist), Path(temp).resolve())
            with self.assertRaisesRegex(ValueError, '一次'):
                dropped_path(tcl.call('list', temp, temp), tcl.splitlist)
            with self.assertRaises(ValueError):
                dropped_path('', tcl.splitlist)

    def test_document_and_missing_input(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'analysis.pptx'
            p.touch()
            with self.assertRaisesRegex(ValueError, 'PPT'):
                validated_source(p)
            with self.assertRaisesRegex(ValueError, '不存在'):
                validated_source(Path(temp) / 'missing.zip')

    def test_frozen_output_not_install_directory(self):
        with patch('bmc_analyzer.gui_input.sys.frozen', True, create=True):
            self.assertEqual(output_base(), Path.home() / 'Documents' / 'DP2220_BMC_Reports')

    def test_worker_error_callback_preserves_exception(self):
        app = AnalyzerApp.__new__(AnalyzerApp)
        app.root = Mock()
        app._failed = Mock()
        with patch('bmc_analyzer.gui.analyze', side_effect=RuntimeError('PPT is not BMC log')):
            app._worker(Path('example.zip'))
        callback = app.root.after.call_args.args[1]
        callback()
        app._failed.assert_called_once_with('PPT is not BMC log')

    def test_busy_drop_is_rejected(self):
        app = AnalyzerApp.__new__(AnalyzerApp)
        app.busy = True
        app.status = Mock()
        app.set_source = Mock()
        self.assertEqual(app.on_drop(Mock(data='other.zip')), 'refuse_drop')
        app.set_source.assert_not_called()
