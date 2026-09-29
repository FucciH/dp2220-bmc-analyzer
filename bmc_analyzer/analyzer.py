from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from .parsers import (
    find_bafi,
    first_row,
    parse_current_alarms,
    parse_firmware,
    parse_fru,
    parse_pipe_tables,
    parse_sel,
    parse_sel_detail,
    parse_sensors,
    read_text,
)
from .rules import (
    analyze_memory_configuration,
    analyze_storage_events,
    build_findings,
    build_inventory_findings,
    build_memory_findings,
    build_operational_findings,
)
from .diagnostics import read_uart, read_inventory, asset_evidence, runtime_evidence, uart_findings
from .triage import build_triage


def _tables_named(tables: List[Dict[str, Any]], label: str) -> List[Dict[str, Any]]:
    return [table for table in tables if table["label"].lower() == label.lower()]


def _to_int(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def _bundle_time(name: str) -> str:
    match = re.search(r"_(\d{8})-(\d{4})", name)
    if not match:
        return ""
    date, time = match.groups()
    return f"{date[:4]}-{date[4:6]}-{date[6:]} {time[:2]}:{time[2:]}"


def analyze_bundle(root: Path, issue: str = "") -> Dict[str, Any]:
    components_dir = root / "Components"
    runtime_dir = root / "Runtime" / "ipmi_dump"
    logs_dir = root / "Logs" / "log"

    system = first_row(read_text(components_dir / "system_info.txt"))
    firmware = parse_firmware(read_text(components_dir / "firmware_info.txt"))
    component_tables = parse_pipe_tables(read_text(components_dir / "components_info.txt"))
    fru = parse_fru(read_text(components_dir / "fru.txt"))
    sensors = parse_sensors(read_text(runtime_dir / "sensor.txt"))
    sel = parse_sel(read_text(runtime_dir / "sel.txt"))
    detail = parse_sel_detail(read_text(runtime_dir / "sel_detail.txt"))
    current_alarms = parse_current_alarms(read_text(logs_dir / "curAlarm.log"), detail, sel["events"])
    bafi = find_bafi(root)

    baseboard_tables = _tables_named(component_tables, "Baseboard Info")
    baseboard = baseboard_tables[0]["rows"] if baseboard_tables else []
    manager = next(
        (
            row
            for row in baseboard
            if row.get("Description", "").upper() == "BMC" or row.get("Name") == "Manager"
        ),
        {},
    )
    full_bmc_version = manager.get("FirmwareVersion", "")
    if full_bmc_version:
        firmware["BMC Full Version"] = full_bmc_version

    serial_log = read_text(root / "Logs" / "bmc_serial.log")
    fsc_log = read_text(logs_dir / "bmc_fsc_debug.txt")
    findings = build_findings(sel["events"], current_alarms, bafi)
    findings.extend(build_inventory_findings(component_tables))
    operational_findings, fan_analysis, sensor_monitor, redisdb, ac_cpld = build_operational_findings(
        full_bmc_version, serial_log, fsc_log, sensors, sel["events"], firmware
    )
    findings.extend(operational_findings)
    severity_order = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(
        key=lambda item: (severity_order.get(item["severity"], 9), item.get("latest_timestamp", ""))
    )

    cpu_rows = _tables_named(component_tables, "CPU Info")
    cpus = cpu_rows[0]["rows"] if cpu_rows else []
    dimm_tables = _tables_named(component_tables, "DIMM Info")
    dimms = dimm_tables[0]["rows"] if dimm_tables else []
    installed_dimms = [row for row in dimms if _to_int(row.get("CapacityMiB")) > 0]
    memory_gib = sum(_to_int(row.get("CapacityMiB")) for row in installed_dimms) / 1024
    host_uart, uart_source = read_uart(root)
    memory_analysis = analyze_memory_configuration(dimms, sel["events"], host_uart)
    findings.extend(build_memory_findings(memory_analysis))
    findings.extend(uart_findings(host_uart, uart_source))
    cached_inventory, asset_source, asset_note = read_inventory(root)
    asset_findings, asset_analysis = asset_evidence(cached_inventory, dimms, firmware, asset_source)
    findings.extend(asset_findings)
    runtime_findings, runtime_analysis = runtime_evidence(root)
    findings.extend(runtime_findings)

    storage = []
    for table in _tables_named(component_tables, "Storage Device Info"):
        if "Protocol" in table["headers"]:
            storage.extend(table["rows"])
    raid_context = _scan_raid_context(root)
    storage_findings, storage_analysis = analyze_storage_events(sel["events"], raid_context)
    findings.extend(storage_findings)
    findings.sort(
        key=lambda item: (severity_order.get(item["severity"], 9), item.get("latest_timestamp", ""))
    )
    network_tables = _tables_named(component_tables, "BMC Network Interface")
    network = network_tables[0]["rows"] if network_tables else []
    pcie_tables = _tables_named(component_tables, "PCIE Device Info")
    pcie = pcie_tables[0]["rows"] if pcie_tables else []

    numeric_sensors = [sensor for sensor in sensors if sensor["reading"] is not None]
    temperatures = sorted(
        [sensor for sensor in numeric_sensors if "degrees C" in sensor["unit"]],
        key=lambda item: item["reading"],
        reverse=True,
    )
    fan_readings = sorted(
        [sensor for sensor in numeric_sensors if item_unit(sensor) == "RPM"],
        key=lambda item: item["reading"],
    )
    sensor_anomalies = [
        sensor
        for sensor in sensors
        if sensor["status"].lower() not in {"ok", "na"}
        and not sensor["status"].lower().startswith("0x")
    ]

    critical_count = sum(1 for finding in findings if finding["severity"] == "critical")
    warning_count = sum(1 for finding in findings if finding["severity"] == "warning")
    current_critical_count = sum(1 for f in findings if f["severity"] == "critical" and f.get("current"))
    if current_critical_count or any(s["status"].lower() in {"cr", "nr"} for s in sensor_anomalies):
        health = "critical"
    elif current_alarms or critical_count or warning_count or sensor_anomalies:
        health = "warning"
    else:
        health = "normal"

    invalid_time_count = sum(1 for event in sel["events"] if event["date"] == "01/01/2000")
    source_files = [
        "Components/system_info.txt",
        "Components/firmware_info.txt",
        "Components/components_info.txt",
        "Components/fru.txt",
        "Runtime/ipmi_dump/sensor.txt",
        "Runtime/ipmi_dump/sel.txt",
        "Runtime/ipmi_dump/sel_detail.txt",
        "Logs/log/curAlarm.log",
        "Logs/bmc_serial.log",
        "Logs/log/bmc_fsc_debug.txt",
        "Logs/log/hostsystemuart",
    ]

    report = {
        "schema_version": "1.1",
        "bundle_name": root.name,
        "collection_time": _bundle_time(root.name),
        "health": health,
        "system": system,
        "firmware": firmware,
        "inventory": {
            "cpus": cpus,
            "cpu_count": len(cpus),
            "total_cores": sum(_to_int(row.get("TotalCores")) for row in cpus),
            "dimms": dimms,
            "installed_dimm_count": len(installed_dimms),
            "memory_gib": memory_gib,
            "memory_analysis": memory_analysis,
            "storage": storage,
            "storage_count": len(storage),
            "storage_analysis": storage_analysis,
            "network": network,
            "pcie": pcie,
            "fru": fru,
            "asset_analysis": asset_analysis,
        },
        "runtime_analysis": runtime_analysis,
        "sensors": {
            "all": sensors,
            "anomalies": sensor_anomalies,
            "top_temperatures": temperatures[:12],
            "fan_readings": fan_readings,
            "fan_analysis": fan_analysis,
        },
        "process_analysis": {
            "sensor_monitor": sensor_monitor,
            "redisdb_task": redisdb,
            "ac_input_cpld": ac_cpld,
        },
        "sel": {
            "info": sel["info"],
            "event_count": len(sel["events"]),
            "invalid_time_count": invalid_time_count,
            "events": sel["events"],
        },
        "current_alarms": current_alarms,
        "bafi": bafi,
        "findings": findings,
        "summary": {
            "critical_count": critical_count,
            "current_critical_count": current_critical_count,
            "warning_count": warning_count,
            "current_alarm_count": len(current_alarms),
            "sensor_anomaly_count": len(sensor_anomalies),
        },
        "source_files": [p for p in source_files + [uart_source, asset_source, "Runtime/rtos_dump/meminfo", "Runtime/rtos_dump/ps_info.log"] if p and (root / p).is_file()],
        "data_quality": {"notes": [asset_note] if asset_note else [], "missing_core_files": [p for p in source_files[:7] if not (root / p).is_file()]},
    }
    report["triage"] = build_triage(issue, report)
    return report


def item_unit(sensor: Dict[str, Any]) -> str:
    return str(sensor.get("unit", "")).upper()


def _scan_raid_context(root: Path) -> Dict[str, Any]:
    """Look for optional controller logs without treating BMC inventory as a RAID event log."""
    name_pattern = re.compile(r"storcli|perccli|megacli|raid.*(?:event|log)|(?:event|log).*raid", re.I)
    setting_pattern = re.compile(r"maintainpdfailhistory\s*[:=]?\s*(on|off)", re.I)
    found = False
    setting = "unknown"
    for path in root.rglob("*"):
        if not path.is_file() or path.stat().st_size > 20_000_000:
            continue
        candidate = bool(name_pattern.search(path.name))
        if not candidate and "config" not in path.name.lower():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        match = setting_pattern.search(text)
        if candidate:
            found = True
        if match:
            setting = match.group(1).lower()
    return {"broadcom_log_found": found, "maintainpdfailhistory": setting}
