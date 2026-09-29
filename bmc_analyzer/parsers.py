from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


DIVIDER_RE = re.compile(r"^[-=]{5,}$")


def read_text(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def parse_pipe_tables(text: str) -> List[Dict[str, Any]]:
    lines = text.splitlines()
    tables: List[Dict[str, Any]] = []
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        if not (line.startswith("|") and line.endswith("|")):
            index += 1
            continue
        headers = [cell.strip() for cell in line.strip("|").split("|")]
        label = "表格"
        for previous in reversed(lines[max(0, index - 6):index]):
            candidate = previous.strip()
            if candidate and not DIVIDER_RE.match(candidate) and not candidate.startswith("|"):
                label = candidate
                break
        rows = []
        index += 1
        while index < len(lines):
            row_line = lines[index].strip()
            if not (row_line.startswith("|") and row_line.endswith("|")):
                break
            values = [cell.strip() for cell in row_line.strip("|").split("|")]
            values += [""] * (len(headers) - len(values))
            row = {headers[pos] or f"column_{pos + 1}": values[pos] for pos in range(len(headers))}
            if any(value for value in values):
                rows.append(row)
            index += 1
        tables.append({"label": label, "headers": headers, "rows": rows})
    return tables


def first_row(text: str) -> Dict[str, str]:
    tables = parse_pipe_tables(text)
    return tables[0]["rows"][0] if tables and tables[0]["rows"] else {}


def parse_firmware(text: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for key, value in re.findall(r"^([A-Za-z][A-Za-z ]+?)\s*:\s*(.+?)\s*$", text, re.MULTILINE):
        normalized = key.strip()
        if normalized in {"Firmware Revision", "IPMI Version", "Device ID", "Manufacturer ID", "Product ID"}:
            result[normalized] = value.strip()
    bios = re.search(r"^BIOS Version:\s*\n\s*.*?-->\s*(\S+)", text, re.MULTILINE)
    if bios:
        result["BIOS Version"] = bios.group(1)
    active = re.search(r"^BMC Active Image:\s*\n\s*(\S+)", text, re.MULTILINE)
    if active:
        result["BMC Active Image"] = active.group(1)
    for label, key in (
        ("MB CPLD1 Version", "MB CPLD1 Version"),
        ("MB CPLD2 Version", "MB CPLD2 Version"),
    ):
        match = re.search(rf"^{re.escape(label)}:\s*\n\s*([0-9 ]+)", text, re.MULTILINE)
        if match:
            result[key] = ".".join(match.group(1).split())
    return result


def parse_fru(text: str) -> List[Dict[str, str]]:
    devices: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("FRU Device Description"):
            if current:
                devices.append(current)
            current = {"FRU Device Description": line.split(":", 1)[1].strip()}
        elif current is not None and ":" in line:
            key, value = line.split(":", 1)
            current[key.strip()] = value.strip()
    if current:
        devices.append(current)
    return devices


def parse_sensors(text: str) -> List[Dict[str, Any]]:
    sensors: List[Dict[str, Any]] = []
    for raw in text.splitlines():
        if "|" not in raw:
            continue
        parts = [part.strip() for part in raw.split("|")]
        if len(parts) < 4 or parts[0].lower().startswith("ipmitool"):
            continue
        try:
            reading = float(parts[1])
        except ValueError:
            reading = None
        sensors.append(
            {
                "name": parts[0],
                "reading": reading,
                "reading_raw": parts[1],
                "unit": parts[2],
                "status": parts[3],
                "thresholds": parts[4:10],
            }
        )
    return sensors


def parse_sel(text: str) -> Dict[str, Any]:
    info: Dict[str, str] = {}
    entries_match = re.search(r"^Entries\s*:\s*(.+)$", text, re.MULTILINE)
    used_match = re.search(r"^Percent Used\s*:\s*(.+)$", text, re.MULTILINE)
    if entries_match:
        info["entries"] = entries_match.group(1).strip()
    if used_match:
        info["percent_used"] = used_match.group(1).strip()
    events = []
    for raw in text.splitlines():
        if not re.match(r"^\s*[0-9a-fA-F]+\s*\|", raw):
            continue
        parts = [part.strip() for part in raw.split("|")]
        if len(parts) < 6:
            continue
        events.append(
            {
                "record_id": parts[0],
                "date": parts[1],
                "time": parts[2],
                "timestamp": f"{parts[1]} {parts[2]}",
                "sensor": parts[3],
                "event": parts[4],
                "direction": parts[5],
            }
        )
    return {"info": info, "events": events}


def parse_sel_detail(text: str) -> List[Dict[str, str]]:
    records: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("SEL Record ID"):
            if current:
                records.append(current)
            current = {"SEL Record ID": line.split(":", 1)[1].strip()}
        elif current is not None and ":" in line:
            key, value = line.split(":", 1)
            current[key.strip()] = value.strip()
    if current:
        records.append(current)
    return records


def parse_current_alarms(text: str, detail_records: Iterable[Dict[str, str]], events=None) -> List[Dict[str, str]]:
    details = list(detail_records)
    def record_key(value):
        try:
            return int(str(value), 16)
        except (ValueError, TypeError):
            return None
    by_record = {record_key(e.get("record_id")): e for e in (events or []) if record_key(e.get("record_id")) is not None}
    alarms: List[Dict[str, str]] = []
    for raw in text.splitlines():
        fields = dict(re.findall(r"(\w+):([^\s]+)", raw))
        if not fields:
            continue
        sensor_number = fields.get("SensorNumber", "").lower()
        event_data = fields.get("evtdata1", "").lower().zfill(2)
        match = None
        for detail in reversed(details):
            if detail.get("Event Direction") != "Assertion Event":
                continue
            if detail.get("Sensor Number", "").lower() != sensor_number:
                continue
            if detail.get("Event Data", "").lower().startswith(event_data):
                match = detail
                break
        alarm = dict(fields)
        if match:
            alarm.update(
                {
                    "description": match.get("Description", ""),
                    "sensor_type": match.get("Sensor Type", ""),
                    "timestamp": match.get("Timestamp", ""),
                    "record_id": match.get("SEL Record ID", ""),
                }
            )
            event = by_record.get(record_key(match.get("SEL Record ID")))
            if event:
                alarm["sensor"] = event["sensor"]
        alarms.append(alarm)
    return alarms


def find_bafi(root: Path) -> Dict[str, Any]:
    candidates = sorted(root.glob("Logs/**/BAFI.json"), key=lambda item: ("extlog" in str(item), str(item)))
    for path in candidates:
        try:
            payload = json.loads(read_text(path))
        except (json.JSONDecodeError, OSError):
            continue
        triage = payload.get("triage")
        if isinstance(triage, dict):
            return triage
    return {}
