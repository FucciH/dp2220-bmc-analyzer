import unittest

from bmc_analyzer.maintenance import documented_alarm, upgrade_precautions
from bmc_analyzer.rules import (
    analyze_memory_configuration, analyze_storage_events, build_findings,
    build_memory_findings, build_operational_findings, classify, recommendation,
)
from bmc_analyzer.parsers import parse_sel
from bmc_analyzer.report import _finding_cards


class MaintenanceTests(unittest.TestCase):
    def test_v11_partition_and_efuse_rules(self):
        text = """1 | 09/01/2026 | 10:00:00 | Memory Conf_Usage | Upper Critical - going high | Asserted
2 | 09/01/2026 | 10:01:00 | Power Supply Efuse_PwrDrop | Power Supply Failure detected | Asserted
"""
        rules = {item["rule_id"]: item for item in build_findings(parse_sel(text)["events"], [], {})}
        self.assertEqual(rules["BMC-STORAGE-001"]["severity"], "critical")
        self.assertIn("不是服务器硬盘", rules["BMC-STORAGE-001"]["description"])
        self.assertIn("不得自动删除", rules["BMC-STORAGE-001"]["recommendation"])
        self.assertEqual(rules["POWER-EFUSE-001"]["severity"], "critical")
        self.assertIn("不能将 V66 当作 CPLD", rules["POWER-EFUSE-001"]["recommendation"])
        self.assertEqual(classify("Temperature P12V_CPU0_SS_T", "Upper Non-critical going high"), "warning")

    def test_exact_sensor_catalog_not_generic_keyword(self):
        self.assertEqual(classify("Voltage P12V_PSU", "Lower Critical - going low"), "critical")
        self.assertEqual(classify("Fan Fan3_R_Speed", "Lower Critical going low"), "critical")
        self.assertEqual(classify("Critical Interrupt SLOT0_Status", "Bus Correctable error"), "warning")
        self.assertEqual(classify("Processor CPU0_Status", "Correctable machine check error"), "critical")
        self.assertEqual(classify("Watchdog2 Watchdog2", "Power cycle"), "critical")
        self.assertEqual(classify("Memory DIMM050", "Presence Detected"), "ignore")
        self.assertEqual(documented_alarm("UnknownSensor", "Bus Correctable error"), {})

    def test_recovered_catalog_alarm_has_provenance(self):
        events = parse_sel("""1 | 09/01/2026 | 10:00:00 | Fan Fan3_R_Speed | Lower Critical going low | Asserted
2 | 09/01/2026 | 10:01:00 | Fan Fan3_R_Speed | Lower Critical going low | Deasserted
""")["events"]
        item = build_findings(events, [], {})[0]
        self.assertTrue(item["all_recovered"])
        self.assertFalse(item["current"])
        self.assertEqual(item["document_severity"], "critical")
        self.assertIn("不支持热插拔", item["recommendation"])
        self.assertIn("规则依据", _finding_cards([item]))

    def test_log_capacity_is_diagnostic_risk_not_catalog_critical(self):
        self.assertEqual(documented_alarm("Event_Log", "Log almost full")["document_severity"], "ok")
        self.assertEqual(classify("Event_Log", "Log almost full"), "warning")

    def test_upgrade_version_boundaries_and_unknown(self):
        self.assertIn(".ima", upgrade_precautions("41.16.40"))
        for build in [41, 50, 57]:
            self.assertIn("不能保留网络、认证和 SSH", upgrade_precautions(f"41.16.{build}"))
            self.assertNotIn("先双镜像 .ima", upgrade_precautions(f"41.16.{build}"))
        self.assertIn("iptables", upgrade_precautions("41.16.60"))
        for version in ["41.16.58", "41.16.59", "41.16.61"]:
            self.assertIn("未在配置保留约束表单列", upgrade_precautions(version))
        self.assertIn("不能套用", upgrade_precautions(""))
        self.assertIn("不能套用", upgrade_precautions("42.16.40"))
        self.assertNotIn("不能保留网络", upgrade_precautions("41.16.62"))

    def test_upgrade_safety_visible_in_report(self):
        items, *_ = build_operational_findings("41.16.57", "", "", [])
        text = _finding_cards(items)
        self.assertIn("操作前提", text)
        self.assertIn("禁止断电", text)
        self.assertIn("VNC", text)

    def test_memory_recovery_and_uart_are_not_root_cause(self):
        events = parse_sel("""1 | 09/01/2026 | 10:00:00 | Memory DIMM050 | Memory Device Disabled | Asserted
2 | 09/01/2026 | 10:01:00 | Memory DIMM050 | Memory Device Disabled | Deasserted
""")["events"]
        result = analyze_memory_configuration([], events, "DIMM170 training failed\nDIMM050 disabled\nnormal")
        self.assertEqual(len(result["host_uart_evidence"]), 2)
        item = build_memory_findings(result)[0]
        self.assertTrue(item["all_recovered"])
        self.assertFalse(item["current"])
        self.assertIn("连带禁用", item["recommendation"])

    def test_disk_recovery_and_data_safety(self):
        events = parse_sel("""1 | 09/01/2026 | 10:00:00 | Drive Slot / Bay DISK1_Status | Drive Fault | Asserted
2 | 09/01/2026 | 10:01:00 | Drive Slot / Bay DISK1_Status | Drive Fault | Deasserted
""")["events"]
        items, _ = analyze_storage_events(events, {})
        self.assertTrue(items[0]["all_recovered"])
        self.assertFalse(items[0]["current"])
        self.assertIn("禁止", items[0]["recommendation"])
        self.assertIn("PreservedCache", items[0]["recommendation"])

    def test_certificate_and_watchdog_advice_has_conditions(self):
        self.assertIn("V50", recommendation("SSL_Cert_Expiry", "OEM event"))
        self.assertIn("不能仅凭 SEL", recommendation("SSL_Cert_Expiry", "OEM event"))
        self.assertIn("SMS/OS", recommendation("Watchdog2", "Timer expired"))
        self.assertIn("不要未经业务确认关闭", recommendation("Watchdog2", "Timer expired"))
