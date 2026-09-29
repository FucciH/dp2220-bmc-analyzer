import gzip
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from bmc_analyzer.analyzer import analyze_bundle
from bmc_analyzer.archive import materialize_input, discover_bundles, is_archive, _listing_name, _safe_member
from bmc_analyzer.cli import analyze
from bmc_analyzer.diagnostics import asset_evidence, runtime_evidence, read_inventory, read_uart, uart_findings
from bmc_analyzer.rules import analyze_ac_input_cpld_risk, build_findings, recommendation
from bmc_analyzer.parsers import parse_sel, parse_current_alarms
from bmc_analyzer.triage import build_triage


class DiagnosticTests(unittest.TestCase):
    def test_asset_bios_difference_is_not_hardware_failure(self):
        found, data = asset_evidence({'Systems': [{'BiosVersion': 'EG41.16.14'}]}, [], {'BIOS Version': 'EG41.16.19'}, 'inventory.json.gz')
        self.assertEqual(found[0]['rule_id'], 'ASSET-SYNC-001')
        self.assertFalse(found[0]['current'])
        self.assertIn('不能据此确认硬件损坏', found[0]['description'])
        same, _ = asset_evidence({'Systems': [{'BiosVersion': 'EG41.16.19'}]}, [], {'BIOS Version': 'EG41.16.19'}, 'x')
        self.assertEqual(same, [])

    def test_dimms_compare_only_same_slot(self):
        data = {'Systems': [{'Memory': [{'DeviceLocator': 'DIMM000', 'CapacityMiB': 32768}]}]}
        found, _ = asset_evidence(data, [{'DeviceLocator': 'DIMM000', 'CapacityMiB': '65536'}], {}, 'x')
        self.assertEqual(found[0]['rule_id'], 'ASSET-SYNC-002')
        self.assertFalse(found[0]['current'])
        found, _ = asset_evidence(data, [{'DeviceLocator': 'DIMM010', 'CapacityMiB': '65536'}], {}, 'x')
        self.assertEqual(found, [])

    def test_bad_and_gz_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / 'Configuration/conf/redfish/bios'
            folder.mkdir(parents=True)
            p = folder / 'inventory.json.gz'
            p.write_bytes(gzip.compress(json.dumps({'Systems': []}).encode()))
            self.assertEqual(read_inventory(root)[0], {'Systems': []})
            p.write_bytes(b'corrupt')
            self.assertIn('无法读取', read_inventory(root)[2])

    def test_runtime_rss_not_vsz_and_readonly_full_not_fault(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / 'Runtime/rtos_dump'
            folder.mkdir(parents=True)
            (folder/'meminfo').write_text('MemTotal: 1000000 kB\nMemAvailable: 770000 kB\n')
            (folder/'ps_info.log').write_text('USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot 12 1.0 2.0 636000 20000 ? S 10:00 00:00 /usr/local/bin/IPMIMain\n')
            (folder/'df_info.log').write_text('rootfs 100 100 0 100% /\nwww 100 100 0 100% /usr/local/www\nconf 100 20 80 20% /conf\n')
            findings, data = runtime_evidence(root)
            self.assertEqual(findings, [])
            self.assertEqual(data['available_percent'], 77)
            self.assertEqual(data['ipmimain']['rss_kib'], 20000)
            (folder/'meminfo').write_text('MemTotal: 1000000 kB\nMemAvailable: 20000 kB\n')
            (folder/'df_info.log').write_text('conf 100 95 5 95% /conf\n')
            (folder/'dmesg_info.log').write_text('Out of memory: Killed process 12 (IPMIMain)')
            findings, _ = runtime_evidence(root)
            self.assertEqual({f['rule_id'] for f in findings}, {'BMC-RUNTIME-001', 'BMC-RUNTIME-002', 'BMC-RUNTIME-003'})

    def test_uart_log_and_generic_setup_prints(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root/'Logs/log'
            folder.mkdir(parents=True)
            (folder/'hostsystemuart').touch()
            (folder/'hostsystemuart.log').write_text('PciOutOfResourceSetupPage.Entry\nDisableTdxTdMismatchBit return fail: Aborted\nDIMM DIMM060 Disabled - Rank Disabled\nDIMM170 training failed\n')
            text, source = read_uart(root)
            found = uart_findings(text, source)
            self.assertEqual(found[0]['count'], 2)
            self.assertIn('Line 3', found[0]['evidence'])
            self.assertEqual(uart_findings('PciOutOfResourceSetupPage.Entry\nDisableTdxTdMismatchBit return fail: Aborted', 'x'), [])

    def test_dominant_rss_process_is_not_automatically_leak(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / 'Runtime/rtos_dump'
            folder.mkdir(parents=True)
            (folder/'meminfo').write_text('MemTotal: 1000000 kB\nMemAvailable: 100000 kB\n')
            (folder/'ps_info.log').write_text('USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot 12 1.0 2.0 636000 20000 ? S 10:00 00:00 /usr/local/bin/IPMIMain\nsysadmin 13 1.2 70.0 748000 690000 ? S 10:00 00:00 /usr/local/bin/compmanager --daemonize\nUID PID PPID C STIME TTY TIME CMD\nroot 12 1 0 10:00 ? 00:00 /usr/local/bin/IPMIMain\n')
            found, data = runtime_evidence(root)
            self.assertEqual(found[0]['rule_id'], 'BMC-RUNTIME-004')
            self.assertIn('不能凭单次数据确诊', found[0]['description'])
            self.assertIn('compmanager', data['top_rss_processes'][0]['command'])
            self.assertEqual(data['ipmimain']['rss_kib'], 20000)

    def test_old_or_undated_timeouts_not_correlated(self):
        events = [{'sensor': 'PSU1', 'event': 'AC lost', 'direction': 'Asserted', 'timestamp': '09/19/2026 10:00:00'},
                  {'sensor': 'SysRestart', 'event': 'Initiated by warm reset', 'direction': 'Asserted', 'timestamp': '09/19/2026 10:00:20'}]
        for prefix in ['', '2000-01-01T00:00:00 ', '2025-09-19T10:00:30+08:00 ']:
            result = analyze_ac_input_cpld_risk(events, '\n'.join([prefix+'Attempt to send command on unstarted session']*6), {'MB CPLD1 Version': '2.1.4'})
            self.assertEqual(result['confidence'], 'medium')
            self.assertFalse(result['correlated_management_abnormal'])
        result = analyze_ac_input_cpld_risk([], 'CPLD version read fail', {})
        self.assertFalse(result['matched'])

    def test_alarm_scope_not_all_dimms_same_description(self):
        events = parse_sel('1 | 09/01/2026 | 10:00:00 | Memory DIMM000 | Memory Device Disabled | Asserted\n2 | 09/01/2026 | 10:01:00 | Memory DIMM010 | Memory Device Disabled | Asserted')['events']
        alarms = [{'sensor': 'Memory DIMM010', 'description': 'Memory Device Disabled'}]
        found = build_findings(events, alarms, {})
        self.assertFalse(next(f for f in found if f['sensor']=='Memory DIMM000')['current'])
        self.assertTrue(next(f for f in found if f['sensor']=='Memory DIMM010')['current'])
        ambiguous = build_findings(events, [{'description': 'Memory Device Disabled'}], {})
        self.assertFalse(any(f['current'] for f in ambiguous))

    def test_current_alarm_maps_hex_record_to_exact_sensor(self):
        events = [{'record_id': 'a', 'sensor': 'Memory DIMM000'}]
        details = [{'Event Direction':'Assertion Event', 'Sensor Number':'20', 'Event Data':'01ffff', 'SEL Record ID':'000a', 'Description':'Memory Device Disabled'}]
        decoded = parse_current_alarms('SensorNumber:20 evtdata1:1', details, events)
        self.assertEqual(decoded[0]['sensor'], 'Memory DIMM000')

    def test_case_title_is_plan_not_fault_and_network_separation(self):
        triage = build_triage('OS eth1 丢包 风扇全速', {})
        self.assertEqual({p['topic'] for p in triage['plans']}, {'network','fan'})
        self.assertIn('不作为故障', triage['basis'])
        self.assertIn('BMC 管理口', triage['plans'][1]['next_steps'])
        self.assertEqual(build_triage('unknown')['plans'][0]['topic'], 'general')

    def test_bmc_utilization_not_host_memory(self):
        self.assertIn('不是主机 DIMM', recommendation('OEM MEM_Utilization', 'Upper Critical going high'))

    def test_history_critical_does_not_claim_current_critical(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'Runtime/ipmi_dump').mkdir(parents=True)
            (root/'Runtime/ipmi_dump/sel.txt').write_text('1 | 09/01/2026 | 10:00:00 | Processor CPU0 | IERR | Asserted')
            result = analyze_bundle(root)
            self.assertEqual(result['health'], 'warning')
            self.assertEqual(result['summary']['current_critical_count'], 0)


class BatchRegressionTests(unittest.TestCase):
    def make_bundle(self, root):
        (root/'Components').mkdir(parents=True)
        (root/'Components/system_info.txt').write_text('System Info\n')
        (root/'Runtime/ipmi_dump').mkdir(parents=True)

    def test_plain_gz_tar_and_readonly_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)/'bmc.gz'
            with tarfile.open(p, 'w:gz') as archive:
                for name in ['node/Components/system_info.txt', 'node/Runtime/ipmi_dump/sensor.txt']:
                    info = tarfile.TarInfo(name)
                    info.mode = 0o444
                    info.size = 1
                    archive.addfile(info, io.BytesIO(b'x'))
            self.assertTrue(is_archive(p))
            with materialize_input(p) as (roots, warnings):
                self.assertEqual(len(discover_bundles(roots[0])), 1)
                stage = roots[0]
            self.assertFalse(stage.exists())
            ordinary = Path(temp)/'config.gz'
            ordinary.write_bytes(gzip.compress(b'{"key":1}'))
            self.assertFalse(is_archive(ordinary))

    def test_octal_names_and_traversal(self):
        quoted = ''.join('\\%03o'%b for b in '法国'.encode()) + '/log'
        self.assertEqual(_listing_name(quoted), '法国/log')
        self.assertTrue(_safe_member(_listing_name(quoted)))
        self.assertFalse(_safe_member(_listing_name(r'\056\056/outside')))

    def test_nested_four_levels_and_warning(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = io.BytesIO()
            with zipfile.ZipFile(payload, 'w') as archive:
                archive.writestr('node/Components/system_info.txt', 'System Info')
                archive.writestr('node/Runtime/ipmi_dump/sensor.txt', 'sensor')
            for _ in range(4):
                outer = io.BytesIO()
                with zipfile.ZipFile(outer, 'w') as archive:
                    archive.writestr('inner.zip', payload.getvalue())
                payload = outer
            p=Path(temp)/'nested.zip'
            p.write_bytes(payload.getvalue())
            with materialize_input(p) as (roots, warnings):
                self.assertEqual(warnings, [])
                self.assertEqual(len(discover_bundles(roots[0])), 1)
            with zipfile.ZipFile(p, 'w') as archive:
                archive.writestr('broken.zip', b'bad')
            with materialize_input(p) as (_, warnings):
                self.assertIn('broken.zip', warnings[0])

    def test_batch_preserves_snapshots_and_isolates_bad_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)/'source'
            self.make_bundle(root/'a')
            self.make_bundle(root/'b')
            (root/'broken.zip').write_bytes(b'broken')
            with zipfile.ZipFile(root/'工单重启.zip', 'w') as archive:
                archive.writestr('notes.pptx', 'not raw log')
            def same_serial(bundle, issue=''):
                report = analyze_bundle(bundle, issue)
                report['system']['SerialNumber'] = 'SAME-SN'
                return report
            with patch('bmc_analyzer.cli.analyze_bundle', side_effect=same_serial):
                result = analyze(root, Path(temp)/'reports')
                # A repeat output directory must work on Windows as well.
                repeated = analyze(root, Path(temp)/'reports')
            self.assertEqual(len(repeated['items']), 2)
            self.assertEqual(len(result['items']), 2)
            self.assertEqual(len({i['html'] for i in result['items']}), 2)
            self.assertEqual({i['html'].name for i in result['items']}, {'SAME-SN.html'})
            self.assertEqual({r['status'] for r in result['cases']}, {'ok','failed','needs_raw_logs'})
            self.assertTrue((result['index'].parent/'batch.json').is_file())
            html = result['index'].read_text()
            self.assertIn('需补原始', html)


if __name__ == '__main__':
    unittest.main()
