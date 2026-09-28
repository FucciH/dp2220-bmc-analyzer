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
from .rules import build_findings, build_operational_findings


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


def analyze_bundle(root: Path) -> Dict[str, Any]:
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
    current_alarms = parse_current_alarms(read_text(logs_dir / "curAlarm.log"), detail)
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
    operational_findings, fan_analysis, sensor_monitor, redisdb = build_operational_findings(
        full_bmc_version, serial_log, fsc_log, sensors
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

    storage = []
    for table in _tables_named(component_tables, "Storage Device Info"):
        if "Protocol" in table["headers"]:
            storage.extend(table["rows"])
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
    if current_alarms or critical_count:
        health = "critical"
    elif warning_count or sensor_anomalies:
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
    ]

    return {
        "schema_version": "1.0",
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
            "storage": storage,
            "storage_count": len(storage),
            "network": network,
            "pcie": pcie,
            "fru": fru,
        },
        "sensors": {
            "all": sensors,
            "anomalies": sensor_anomalies,
            "top_temperatures": temperatures[:12],
            "fan_readings": fan_readings,
            "fan_analysis": fan_analysis,
        },
        "process_analysis": {"sensor_monitor": sensor_monitor, "redisdb_task": redisdb},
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
            "warning_count": warning_count,
            "current_alarm_count": len(current_alarms),
            "sensor_anomaly_count": len(sensor_anomalies),
        },
        "source_files": source_files,
    }


def item_unit(sensor: Dict[str, Any]) -> str:
    return str(sensor.get("unit", "")).upper()
