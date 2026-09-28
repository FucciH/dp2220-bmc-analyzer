import unittest

from bmc_analyzer.parsers import parse_current_alarms, parse_pipe_tables, parse_sel, parse_sel_detail, parse_sensors
from bmc_analyzer.rules import (
    analyze_fan_state,
    analyze_redisdb_crash,
    analyze_sensor_monitor_crash,
    build_findings,
    build_operational_findings,
    version_in_range,
    version_less_than,
)


class ParserTests(unittest.TestCase):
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
        findings, _, _, _ = build_operational_findings("41.16.62", serial, "", [])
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
        findings, _, _, _ = build_operational_findings("41.16.57", serial, "", [])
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
        findings, _, _, _ = build_operational_findings("41.16.57", serial, "", [])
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
        findings, fan, process, redisdb = build_operational_findings("41.16.57", "", "", [])
        self.assertEqual(findings[0]["rule_id"], "BMC-FW-001")
        self.assertEqual(fan["status"], "unknown")
        self.assertEqual(process["count"], 0)
        self.assertEqual(redisdb["count"], 0)


if __name__ == "__main__":
    unittest.main()
