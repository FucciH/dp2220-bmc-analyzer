import unittest

from bmc_analyzer.parsers import parse_current_alarms, parse_pipe_tables, parse_sel, parse_sel_detail, parse_sensors
from bmc_analyzer.rules import (
    analyze_fan_state,
    analyze_ac_input_cpld_risk,
    analyze_memory_configuration,
    analyze_storage_events,
    build_memory_findings,
    build_inventory_findings,
    analyze_redisdb_crash,
    analyze_sensor_monitor_crash,
    build_findings,
    build_operational_findings,
    version_in_range,
    version_less_than,
)


class ParserTests(unittest.TestCase):
    def test_case_signatures_preserve_assertion_and_recovery_evidence(self):
        text = """1 | 08/17/2026 | 11:29:18 | Platform Alert SSL_Cert_Expiry | Platform generated SNMP trap, OEM format | Asserted
2 | 08/17/2026 | 13:24:31 | Platform Alert SSL_Cert_Expiry | Platform generated SNMP trap, OEM format | Deasserted
3 | 08/11/2026 | 23:49:44 | Memory DIMM050 | Correctable ECC logging limit reached | Asserted
4 | 08/12/2026 | 00:25:33 | Memory DIMM050 | Correctable ECC logging limit reached | Asserted
5 | 04/30/2026 | 13:00:00 | Temperature Inlet_Temp | Upper Critical going high | Asserted
6 | 04/30/2026 | 14:17:45 | Temperature Inlet_Temp | Upper Critical going high | Deasserted
7 | 05/18/2026 | 05:31:55 | Watchdog2 Watchdog2 | Power cycle | Asserted
8 | 05/18/2026 | 05:31:55 | Watchdog2 Watchdog2 | Power cycle | Deasserted
9 | 04/30/2026 | 12:00:00 | Critical Interrupt | Bus Fatal Error | Asserted
"""
        findings = build_findings(parse_sel(text)["events"], [], {})
        rules = {item["rule_id"]: item for item in findings}
        self.assertTrue(rules["BMC-CERT-001"]["all_recovered"])
        self.assertFalse(rules["BMC-CERT-001"]["current"])
        self.assertEqual(rules["MEM-ECC-001"]["count"], 2)
        self.assertEqual(rules["MEM-ECC-001"]["record_ids"], ["3", "4"])
        self.assertTrue(rules["THERMAL-001"]["all_recovered"])
        self.assertTrue(rules["RESET-WDT-001"]["all_recovered"])
        self.assertEqual(rules["PCIE-BUS-001"]["severity"], "critical")

    def test_asset_gap_requires_empty_table_and_controller_evidence(self):
        empty = {"label": "PCIE Device Info", "rows": []}
        controller = {"label": "Storage Device Info", "rows": [{"Name": "RAIDStorage0", "Model": "MegaRAID 9560-8i"}]}
        self.assertEqual(build_inventory_findings([empty, controller])[0]["rule_id"], "ASSET-PCIE-001")
        self.assertEqual(build_inventory_findings([empty]), [])
        self.assertEqual(build_inventory_findings([controller]), [])
        present = {"label": "PCIE Device Info", "rows": [{"Name": "SLOT_03"}]}
        self.assertEqual(build_inventory_findings([present, controller]), [])

    def test_pipe_table(self):
        text = """CPU Info
| ID | Model | TotalCores |
| 0 | Test CPU | 32 |
"""
        tables = parse_pipe_tables(text)
        self.assertEqual(tables[0]["label"], "CPU Info")
        self.assertEqual(tables[0]["rows"][0]["Model"], "Test CPU")

    def test_sensor(self):
        sensors = parse_sensors("CPU0_Temp | 47.000 | degrees C | ok | na | na | na | 86 | 89 | na")
        self.assertEqual(sensors[0]["reading"], 47.0)
        self.assertEqual(sensors[0]["status"], "ok")

    def test_sel_alarm_and_recovery(self):
        text = """Entries : 3
ipmitool sel elist
  1 | 05/04/2026 | 09:34:11 | Processor CPU0_Status | IERR | Asserted
  2 | 05/04/2026 | 09:54:06 | Processor CPU0_Status | IERR | Deasserted
  3 | 05/04/2026 | 10:04:58 | Processor CPU0_Status | FRB2/Hang in POST failure | Asserted
"""
        sel = parse_sel(text)
        findings = build_findings(sel["events"], [], {})
        ierr = next(item for item in findings if item["event"] == "IERR")
        self.assertTrue(ierr["all_recovered"])
        self.assertEqual(len(findings), 2)

    def test_current_alarm_decoding(self):
        detail = """SEL Record ID : 03a5
 Timestamp : 05/04/2026 10:04:58
 Sensor Type : Processor
 Sensor Number : a3
 Event Direction : Assertion Event
 Event Data : 03ffff
 Description : FRB2/Hang in POST failure
"""
        records = parse_sel_detail(detail)
        alarm = "TimeStamp:69f86f4a SensorType:7 SensorNumber:a3 SeverityLevel:2 evtdata1:3"
        decoded = parse_current_alarms(alarm, records)
        self.assertEqual(decoded[0]["description"], "FRB2/Hang in POST failure")

    def test_numeric_firmware_version_comparison(self):
        self.assertTrue(version_less_than("41.16.57", "41.16.62"))
        self.assertFalse(version_less_than("41.16.62", "41.16.62"))
        self.assertFalse(version_less_than("41.16.100", "41.16.62"))
        self.assertTrue(version_in_range("41.16.40", "41.16.40", "41.16.62"))
        self.assertTrue(version_in_range("41.16.61", "41.16.40", "41.16.62"))
        self.assertFalse(version_in_range("41.16.39", "41.16.40", "41.16.62"))
        self.assertFalse(version_in_range("41.16.62", "41.16.40", "41.16.62"))

    def test_sensor_monitor_crash_without_reset(self):
        serial = """2026-04-01T10:00:00+08:00 SensorMonitor received segmentation fault signal 11
2026-04-01T10:00:02+08:00 other log
"""
        result = analyze_sensor_monitor_crash(serial)
        self.assertEqual(result["unrecovered_count"], 1)

    def test_sensor_monitor_crash_with_confirmed_reset(self):
        serial = """2026-04-01T10:00:00+08:00 SensorMonitor received SIGSEGV
2026-04-01T10:00:02+08:00 Restarting BMC system
"""
        result = analyze_sensor_monitor_crash(serial)
        self.assertEqual(result["unrecovered_count"], 0)
        self.assertEqual(result["recovery_cycle_count"], 1)

    def test_repeated_crashes_then_ami_recovery_are_lower_risk(self):
        serial = """2026-04-01T10:00:00+08:00 Thread 5716 (SensorMonitorTa) received SIGSEGV
2026-04-01T10:01:00+08:00 Thread 5816 (SensorMonitorTa) received SIGSEGV
2026-04-01T10:02:00+08:00 Thread 5916 (SensorMonitorTa) received SIGSEGV
2026-04-01T10:02:14+08:00 BMC or IPMI reboot OK
2026-04-01T12:00:00+08:00 normal operation
"""
        result = analyze_sensor_monitor_crash(serial)
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["recovered_count"], 3)
        self.assertEqual(result["unrecovered_count"], 0)
        self.assertEqual(result["max_crashes_before_recovery"], 3)
        findings, _, _, _, _ = build_operational_findings("41.16.62", serial, "", [])
        process_finding = next(item for item in findings if item["rule_id"] == "BMC-PROC-002")
        self.assertEqual(process_finding["severity"], "info")

    def test_recovery_clock_reset_does_not_create_decades_of_stability(self):
        serial = """2026-04-01T10:00:00+08:00 SensorMonitor received SIGSEGV
2000-01-01T08:00:13+08:00 BMC or IPMI reboot OK
2026-04-02T10:00:00+08:00 normal operation after clock sync
"""
        result = analyze_sensor_monitor_crash(serial)
        self.assertEqual(result["stable_seconds_after_recovery"], 86400)

    def test_redisdb_crash_with_2000_timestamp_requires_remediation(self):
        serial = """2026-04-01T10:00:00+08:00 Thread 812 (RedisDBTask) received SIGSEGV
2000-01-01T08:00:02+08:00 BMC startup
2026-04-01T10:10:00+08:00 clock synchronized
"""
        result = analyze_redisdb_crash(serial)
        self.assertEqual(result["reset_count"], 1)
        self.assertEqual(result["unreset_count"], 0)
        findings, _, _, _, _ = build_operational_findings("41.16.57", serial, "", [])
        finding = next(item for item in findings if item["rule_id"] == "BMC-PROC-003")
        self.assertEqual(finding["severity"], "warning")
        self.assertEqual(finding["status_label"], "已复位，仍须整改")
        self.assertIn("41.16.62", finding["recommendation"])

    def test_redisdb_crash_without_reset_is_critical(self):
        serial = """2026-04-01T10:00:00+08:00 Thread 812 (RedisDBTask) received SIGSEGV
2026-04-01T10:10:00+08:00 other log
"""
        result = analyze_redisdb_crash(serial)
        self.assertEqual(result["unreset_count"], 1)
        findings, _, _, _, _ = build_operational_findings("41.16.57", serial, "", [])
        finding = next(item for item in findings if item["rule_id"] == "BMC-PROC-003")
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["status_label"], "未复位，严重风险")

    def test_all_fans_full_speed(self):
        sensors = [
            {"name": f"Fan{index}_PWM", "reading": 100.0, "unit": "percent", "status": "ok", "thresholds": []}
            for index in range(1, 5)
        ]
        sensors.append(
            {"name": "CPU0_Temp", "reading": 90.0, "unit": "degrees C", "status": "cr", "thresholds": ["na"] * 6}
        )
        result = analyze_fan_state(sensors)
        self.assertTrue(result["current_full_speed"])
        self.assertEqual(result["status"], "full_speed")
        self.assertEqual(result["possible_causes"][0]["code"], "thermal_protection")

    def test_high_rpm_without_pwm_is_not_called_full_speed(self):
        sensors = [
            {"name": "Fan1_F_Speed", "reading": 16000.0, "unit": "RPM", "status": "ok", "thresholds": []}
        ]
        result = analyze_fan_state(sensors)
        self.assertFalse(result["current_full_speed"])
        self.assertEqual(result["status"], "unknown")

    def test_low_bmc_version_finding(self):
        findings, fan, process, redisdb, ac_cpld = build_operational_findings("41.16.57", "", "", [])
        self.assertEqual(findings[0]["rule_id"], "BMC-FW-001")
        self.assertEqual(fan["status"], "unknown")
        self.assertEqual(process["count"], 0)
        self.assertEqual(redisdb["count"], 0)
        self.assertFalse(ac_cpld["matched"])

    def test_ac_lost_old_cpld_reset_and_ipmi_timeout_is_high_risk(self):
        events = [
            {"sensor": "PSU1_Status", "event": "Power Supply AC lost", "direction": "Asserted", "timestamp": "09/19/2026 10:00:00", "record_id": "10"},
            {"sensor": "SysRestart", "event": "Initiated by warm reset", "direction": "Asserted", "timestamp": "09/19/2026 10:00:20", "record_id": "11"},
        ]
        serial = "\n".join(["2026-09-19T10:00:30+08:00 Attempt to send command on unstarted session. The socket may have possible timed out"] * 6)
        firmware = {"MB CPLD1 Version": "2.1.4", "MB CPLD2 Version": "2.1.3"}
        result = analyze_ac_input_cpld_risk(events, serial, firmware)
        self.assertEqual(result["confidence"], "high")
        findings, _, _, _, _ = build_operational_findings("41.16.57", serial, "", [], events, firmware)
        finding = next(item for item in findings if item["rule_id"] == "BMC-POWER-001")
        self.assertEqual(finding["severity"], "critical")
        self.assertIn("2.1.5", finding["recommendation"])

    def test_ac_lost_without_correlated_evidence_does_not_trigger_special_rule(self):
        events = [{"sensor": "PSU1_Status", "event": "Power Supply AC lost", "direction": "Asserted", "timestamp": "", "record_id": "1"}]
        findings, _, _, _, _ = build_operational_findings("41.16.62", "", "", [], events, {"MB CPLD1 Version": "2.1.5"})
        self.assertFalse(any(item.get("rule_id") == "BMC-POWER-001" for item in findings))

    def test_memory_mixed_and_unsupported_count(self):
        dimms = [
            {"DeviceLocator": f"DIMM{i:03d}", "CapacityMiB": "65536", "Manufacturer": "OEM", "PartNumber": "MODEL-A", "OperatingSpeedMhz": "4800"}
            for i in range(13)
        ]
        dimms[-1]["PartNumber"] = "MODEL-B"
        analysis = analyze_memory_configuration(dimms, [])
        self.assertFalse(analysis["valid_count"])
        self.assertTrue(analysis["mixed"])
        rule_ids = {item["rule_id"] for item in build_memory_findings(analysis)}
        self.assertEqual(rule_ids, {"MEM-TOPO-002", "MEM-MIX-001"})

    def test_memory_disabled_event_uses_document_warning_without_claiming_current(self):
        events = [{"sensor": "Memory DIMM050", "event": "Memory Device Disabled", "direction": "Asserted"}]
        analysis = analyze_memory_configuration([], events)
        finding = build_memory_findings(analysis)[0]
        self.assertEqual(finding["rule_id"], "MEM-TOPO-001")
        self.assertEqual(finding["severity"], "warning")
        self.assertFalse(finding["current"])
        self.assertIn("DIMM050", finding["recommendation"])

    def test_disk_fault_requests_broadcom_log_and_setting_check(self):
        events = [{"sensor": "DISK11_Status", "event": "Drive Fault", "direction": "Asserted", "timestamp": "2026-01-01", "record_id": "55"}]
        findings, analysis = analyze_storage_events(events, {"broadcom_log_found": False, "maintainpdfailhistory": "unknown"})
        self.assertEqual(findings[0]["rule_id"], "DISK-RAID-001")
        self.assertIn("Broadcom", findings[0]["recommendation"])
        self.assertIn("maintainpdfailhistory", findings[0]["recommendation"])
        self.assertFalse(analysis["broadcom_log_found"])

    def test_maintain_pd_fail_history_on_is_critical(self):
        events = [{"sensor": "DISK4_Status", "event": "Drive Fault", "direction": "Asserted", "timestamp": "", "record_id": "1"}]
        findings, _ = analyze_storage_events(events, {"broadcom_log_found": True, "maintainpdfailhistory": "on"})
        self.assertEqual(findings[0]["severity"], "critical")


if __name__ == "__main__":
    unittest.main()
