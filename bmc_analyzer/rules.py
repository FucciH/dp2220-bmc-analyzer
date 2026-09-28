from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Tuple


BMC_IPMIMAIN_SAFE_VERSION = "41.16.62"
BMC_REDISDB_AFFECTED_MIN_VERSION = "41.16.40"
FAN_FULL_SPEED_PWM = 95.0


CRITICAL_PATTERNS = (
    r"\bierr\b",
    r"caterr",
    r"frb2",
    r"hang in post",
    r"uncorrectable",
    r"non[- ]recoverable",
    r"thermal trip",
    r"machine check.*fatal",
)

WARNING_PATTERNS = (
    r"timer expired",
    r"watchdog",
    r"configuration error",
    r"ac lost",
    r"redundancy lost",
    r"predictive failure",
    r"critical threshold",
    r"failure",
    r"failed",
    r"fault",
    r"correctable.*error",
)

IGNORE_PATTERNS = (
    r"presence detected",
    r"drive present",
    r"device enabled",
    r"fully redundant",
    r"s0/g0: working",
    r"s5/g2: soft-off",
    r"initiated by (power up|warm reset)",
    r"state asserted",
    r"version change",
    r"^present$",
)


def classify(sensor: str, event: str) -> str:
    content = f"{sensor} {event}".lower()
    if any(re.search(pattern, content) for pattern in CRITICAL_PATTERNS):
        return "critical"
    if any(re.search(pattern, content) for pattern in WARNING_PATTERNS):
        return "warning"
    if any(re.search(pattern, event.lower()) for pattern in IGNORE_PATTERNS):
        return "ignore"
    return "info"


def recommendation(sensor: str, event: str) -> str:
    content = f"{sensor} {event}".lower()
    if "frb2" in content or "hang in post" in content:
        return "检查 CPU 安装、供电、BIOS/微码与主板状态；优先结合同时间 Crashdump/BAFI 首错定位，处理后冷启动复测。"
    if "ierr" in content or "caterr" in content or "machine check" in content:
        return "导出并核对 Crashdump/BAFI；按首错 Socket 排查 CPU、主板插槽和供电，保留 PPIN/时间戳供研发复核。"
    if "watchdog" in content or "timer expired" in content:
        return "回看该事件之前 30 分钟的 CPU、内存和 POST 事件；Watchdog 通常是结果，应优先处理前序硬件异常。"
    if "configuration error" in content:
        return "核对 CPU/内存拓扑、BIOS 配置和固件兼容矩阵；结合 POST Code 与前序复位原因复查。"
    if "ac lost" in content or "redundancy lost" in content or "power supply" in content:
        return "检查对应 PSU、电源线、PDU 与输入电压；若已恢复，仍建议核对同时间机房供电事件。"
    if "memory" in content or "dimm" in content:
        return "记录 DIMM 槽位与序列号，检查插接和兼容性；累计可纠错或出现不可纠错错误时安排更换。"
    if "thermal" in content or "temperature" in content:
        return "检查风道、风扇、散热器安装与环境进风温度，确认温度恢复后再进行压力测试。"
    return "结合事件时间、对应传感器和相邻 SEL 记录进行现场复核。"


def _pair_recovery(events: List[Dict[str, Any]]) -> None:
    open_assertions: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for event in events:
        key = (event["sensor"].lower(), event["event"].lower())
        if event["direction"].lower().startswith("assert"):
            event["recovered"] = False
            open_assertions.setdefault(key, []).append(event)
        elif event["direction"].lower().startswith("deassert") and open_assertions.get(key):
            assertion = open_assertions[key].pop()
            assertion["recovered"] = True
            assertion["recovery_timestamp"] = event["timestamp"]


def build_findings(
    events: List[Dict[str, Any]], current_alarms: Iterable[Dict[str, str]], bafi: Dict[str, Any]
) -> List[Dict[str, Any]]:
    _pair_recovery(events)
    current_descriptions = {
        alarm.get("description", "").lower() for alarm in current_alarms if alarm.get("description")
    }
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for event in events:
        if not event["direction"].lower().startswith("assert"):
            continue
        severity = classify(event["sensor"], event["event"])
        if severity in {"ignore", "info"}:
            continue
        key = (event["sensor"], event["event"])
        item = grouped.get(key)
        if item is None:
            item = {
                "severity": severity,
                "title": f"{event['sensor']}：{event['event']}",
                "sensor": event["sensor"],
                "event": event["event"],
                "count": 0,
                "first_timestamp": event["timestamp"],
                "latest_timestamp": event["timestamp"],
                "record_ids": [],
                "all_recovered": True,
                "current": False,
                "recommendation": recommendation(event["sensor"], event["event"]),
                "source": "Runtime/ipmi_dump/sel.txt",
            }
            grouped[key] = item
        item["count"] += 1
        item["latest_timestamp"] = event["timestamp"]
        item["record_ids"].append(event["record_id"])
        item["all_recovered"] = item["all_recovered"] and bool(event.get("recovered"))
        if event["event"].lower() in current_descriptions:
            item["current"] = True

    findings = list(grouped.values())
    if bafi:
        priority = bafi.get("FRU_Replacement_Priority", {})
        first_socket = bafi.get("First_Error_Occurred_On_Socket", "未知")
        actions = []
        if isinstance(priority, dict):
            for component, detail in priority.items():
                action = detail.get("Suggested_actions", "") if isinstance(detail, dict) else str(detail)
                actions.append(f"{component}: {action}".strip())
        findings.append(
            {
                "severity": "critical",
                "title": f"Crashdump/BAFI 首错定位 Socket {first_socket}",
                "sensor": "CPU Crashdump",
                "event": "; ".join(actions) or "检测到处理器 Crashdump",
                "count": 1,
                "first_timestamp": bafi.get("Crashdump_timestamp", ""),
                "latest_timestamp": bafi.get("Crashdump_timestamp", ""),
                "record_ids": [],
                "all_recovered": False,
                "current": False,
                "recommendation": "按 BAFI 建议优先排查首错 Socket；更换前先交叉检查 CPU、插槽、主板供电与 BIOS/微码，并保留原始 Crashdump 供研发确认。",
                "source": "Logs/crashdump/json/BAFI.json",
                "bafi": bafi,
            }
        )
    order = {"critical": 0, "warning": 1, "info": 2}
    return sorted(findings, key=lambda item: (order[item["severity"]], item["latest_timestamp"]), reverse=False)


def version_tuple(value: str) -> Tuple[int, ...]:
    """Convert a dotted firmware version to numeric components."""
    return tuple(int(part) for part in re.findall(r"\d+", value or ""))


def version_less_than(value: str, minimum: str) -> bool:
    current = version_tuple(value)
    target = version_tuple(minimum)
    if not current or not target:
        return False
    width = max(len(current), len(target))
    return current + (0,) * (width - len(current)) < target + (0,) * (width - len(target))


def version_in_range(value: str, minimum: str, maximum_exclusive: str) -> bool:
    """Return whether a dotted version is in [minimum, maximum_exclusive)."""
    current = version_tuple(value)
    lower = version_tuple(minimum)
    upper = version_tuple(maximum_exclusive)
    if not current or not lower or not upper:
        return False
    width = max(len(current), len(lower), len(upper))
    normalized = current + (0,) * (width - len(current))
    return lower + (0,) * (width - len(lower)) <= normalized < upper + (0,) * (width - len(upper))


def analyze_sensor_monitor_crash(serial_log: str) -> Dict[str, Any]:
    """Correlate SensorMonitor crashes with AMI recovery/reset completion."""
    fault = re.compile(
        r"(?:SensorMonitor.*(?:seg(?:mentation|ment)?\s*fault|SIGSEGV|signal\s*(?:11|SEGV)|段错误)"
        r"|(?:seg(?:mentation|ment)?\s*fault|SIGSEGV|signal\s*(?:11|SEGV)|段错误).*SensorMonitor)",
        re.IGNORECASE,
    )
    recovery = re.compile(
        r"(?:BMC\s+or\s+IPMI\s+reboot\s+OK|Restarting\s+BMC\s+system|reboot:\s*Restarting\s+system|"
        r"System\s+is\s+going\s+down\s+for\s+reboot|BMC\s+(?:cold\s+)?reset\s+(?:requested|initiated))",
        re.IGNORECASE,
    )
    lines = serial_log.splitlines()
    recovery_indexes = [index for index, line in enumerate(lines) if recovery.search(line)]

    def timestamp(line: str) -> str:
        match = re.search(
            r"(\d{4}-\d{2}-\d{2}(?:T|\s)\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)",
            line,
        )
        return match.group(1) if match else ""

    hits = []
    for index, line in enumerate(lines):
        if not fault.search(line):
            continue
        confirmed_recovery = next((position for position in recovery_indexes if position > index), None)
        hits.append(
            {
                "line_number": index + 1,
                "timestamp": timestamp(line),
                "line": line.strip()[:800],
                "confirmed_reset_after": confirmed_recovery is not None,
                "recovery_line_number": confirmed_recovery + 1 if confirmed_recovery is not None else None,
            }
        )

    cycles = []
    previous_recovery = -1
    for recovery_index in recovery_indexes:
        cycle_hits = [
            hit
            for hit in hits
            if previous_recovery < hit["line_number"] - 1 < recovery_index
        ]
        if cycle_hits:
            cycles.append(
                {
                    "crash_count": len(cycle_hits),
                    "first_crash_timestamp": cycle_hits[0]["timestamp"],
                    "latest_crash_timestamp": cycle_hits[-1]["timestamp"],
                    "recovery_timestamp": timestamp(lines[recovery_index]),
                    "recovery_line_number": recovery_index + 1,
                }
            )
        previous_recovery = recovery_index

    stable_seconds = None
    if cycles:
        final_timestamp = next((timestamp(line) for line in reversed(lines) if timestamp(line)), "")
        try:
            recovered_at = datetime.fromisoformat(cycles[-1]["recovery_timestamp"].replace("Z", "+00:00"))
            last_crash_at = datetime.fromisoformat(cycles[-1]["latest_crash_timestamp"].replace("Z", "+00:00"))
            observed_until = datetime.fromisoformat(final_timestamp.replace("Z", "+00:00"))
            # A cold BMC reset can temporarily put the clock back to year 2000.
            # The crash time is then the safer lower bound for the stable period.
            stable_from = max(recovered_at, last_crash_at)
            if observed_until >= stable_from:
                stable_seconds = int((observed_until - stable_from).total_seconds())
        except (TypeError, ValueError):
            stable_seconds = None

    unrecovered_count = sum(1 for hit in hits if not hit["confirmed_reset_after"])
    return {
        "count": len(hits),
        "recovered_count": len(hits) - unrecovered_count,
        "unrecovered_count": unrecovered_count,
        "recovery_cycle_count": len(cycles),
        "max_crashes_before_recovery": max((cycle["crash_count"] for cycle in cycles), default=0),
        "stable_seconds_after_recovery": stable_seconds,
        "cycles": cycles,
        "hits": hits,
    }


def analyze_redisdb_crash(serial_log: str) -> Dict[str, Any]:
    """Find RedisDBTask SIGSEGV and use a later year-2000 timestamp as BMC-reset evidence."""
    fault = re.compile(
        r"(?:RedisDBTask.*(?:received\s+SIGSEGV|seg(?:mentation|ment)?\s*fault|signal\s*(?:11|SEGV)|段错误)"
        r"|(?:received\s+SIGSEGV|seg(?:mentation|ment)?\s*fault|signal\s*(?:11|SEGV)|段错误).*RedisDBTask)",
        re.IGNORECASE,
    )
    reset_clock = re.compile(r"\b2000-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", re.IGNORECASE)
    timestamp_pattern = re.compile(
        r"(\d{4}-\d{2}-\d{2}(?:T|\s)\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)"
    )
    lines = serial_log.splitlines()
    reset_indexes = [index for index, line in enumerate(lines) if reset_clock.search(line)]
    hits = []
    for index, line in enumerate(lines):
        if not fault.search(line):
            continue
        reset_index = next((position for position in reset_indexes if position > index), None)
        timestamp_match = timestamp_pattern.search(line)
        hits.append(
            {
                "line_number": index + 1,
                "timestamp": timestamp_match.group(1) if timestamp_match else "",
                "line": line.strip()[:800],
                "bmc_reset_after": reset_index is not None,
                "reset_line_number": reset_index + 1 if reset_index is not None else None,
                "reset_evidence": lines[reset_index].strip()[:800] if reset_index is not None else "",
            }
        )
    reset_count = sum(1 for hit in hits if hit["bmc_reset_after"])
    return {
        "count": len(hits),
        "reset_count": reset_count,
        "unreset_count": len(hits) - reset_count,
        "hits": hits,
    }


def _duration_text(seconds: Any) -> str:
    if not isinstance(seconds, int) or seconds < 0:
        return ""
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    parts = []
    if days:
        parts.append(f"{days}天")
    if hours:
        parts.append(f"{hours}小时")
    if minutes or not parts:
        parts.append(f"{minutes}分钟")
    return "".join(parts)


def _numeric_threshold(value: Any) -> Any:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def analyze_fan_state(
    sensors: List[Dict[str, Any]], serial_log: str = "", fsc_log: str = "", sensor_monitor: Dict[str, Any] = None
) -> Dict[str, Any]:
    sensor_monitor = sensor_monitor or {"unrecovered_count": 0}
    pwm = [
        sensor
        for sensor in sensors
        if re.fullmatch(r"Fan\d+_PWM", sensor.get("name", ""), re.IGNORECASE)
        and sensor.get("reading") is not None
        and str(sensor.get("unit", "")).lower() == "percent"
    ]
    current_full_speed = len(pwm) >= 2 and all(sensor["reading"] >= FAN_FULL_SPEED_PWM for sensor in pwm)
    elevated = len(pwm) >= 2 and all(sensor["reading"] >= 80 for sensor in pwm)

    explicit_pattern = re.compile(
        r"(?:fan.{0,50}(?:full.?speed|fullspeed|fail.?safe|100\s*%|pwm\s+(?:to\s+)?(?:9[5-9]|100))"
        r"|(?:full.?speed|fullspeed|fail.?safe).{0,50}fan)",
        re.IGNORECASE,
    )
    explicit_hits = [line.strip()[:500] for line in fsc_log.splitlines() if explicit_pattern.search(line)]

    hot_sensors = []
    for sensor in sensors:
        if "degrees c" not in str(sensor.get("unit", "")).lower() or sensor.get("reading") is None:
            continue
        thresholds = sensor.get("thresholds", [])
        upper_noncritical = _numeric_threshold(thresholds[3]) if len(thresholds) > 3 else None
        abnormal_status = str(sensor.get("status", "")).lower() not in {"ok", "na"}
        if abnormal_status or (upper_noncritical is not None and sensor["reading"] >= upper_noncritical):
            hot_sensors.append(sensor)

    failed_fans = [
        sensor
        for sensor in sensors
        if re.match(r"Fan\d+_(?:F|R)_Speed", sensor.get("name", ""), re.IGNORECASE)
        and (sensor.get("reading") == 0 or str(sensor.get("status", "")).lower() not in {"ok", "na"})
    ]
    causes = []
    if hot_sensors:
        causes.append(
            {
                "code": "thermal_protection",
                "label": "温度达到告警阈值，风扇保护性提速",
                "evidence": ", ".join(f"{item['name']}={item['reading']:g}°C" for item in hot_sensors[:6]),
            }
        )
    if failed_fans:
        causes.append(
            {
                "code": "fan_failure",
                "label": "风扇缺失、停转或状态异常，剩余风扇补偿提速",
                "evidence": ", ".join(item["name"] for item in failed_fans[:6]),
            }
        )
    if sensor_monitor.get("unrecovered_count", 0):
        causes.append(
            {
                "code": "ipmimain_failsafe",
                "label": "SensorMonitor 段错误且未见 BMC 复位，风扇控制可能进入保护态",
                "evidence": f"未恢复段错误 {sensor_monitor['unrecovered_count']} 次",
            }
        )
    if re.search(r"Loading\s+.*hs_fsc_high_performance", fsc_log, re.IGNORECASE):
        causes.append(
            {
                "code": "high_performance_mode",
                "label": "BMC 加载高性能风扇策略",
                "evidence": "bmc_fsc_debug.txt: hs_fsc_high_performance",
            }
        )
    if explicit_hits:
        causes.append(
            {
                "code": "explicit_failsafe_or_command",
                "label": "风扇控制日志存在全速、Fail-safe 或高 PWM 指令",
                "evidence": explicit_hits[-1],
            }
        )
    if current_full_speed and not causes:
        sensor_errors = len(
            re.findall(r"(?:sensor.{0,30}(?:read|reading).{0,20}(?:fail|error)|I2C\s+BUS\s+BUSY)", serial_log, re.IGNORECASE)
        )
        if sensor_errors >= 3:
            causes.append(
                {
                    "code": "sensor_communication",
                    "label": "多次传感器/I2C 读取异常，风扇可能进入失效保护全速",
                    "evidence": f"相关日志 {sensor_errors} 条",
                }
            )
    if current_full_speed and re.search(
        r"(?:Init\s+Fan\s+Speed\s+Control|BMC\s+or\s+IPMI\s+reboot\s+OK)",
        "\n".join(serial_log.splitlines()[-300:]),
        re.IGNORECASE,
    ):
        causes.append(
            {
                "code": "bmc_startup_transient",
                "label": "日志尾部存在 BMC/IPMI 启动或风扇控制初始化，可能是启动暂态全速",
                "evidence": "bmc_serial.log 尾部 300 行存在启动/初始化标记",
            }
        )
    if current_full_speed and not causes:
        causes.append(
            {
                "code": "unknown",
                "label": "已确认风扇全速，但本次日志未定位明确触发源",
                "evidence": "建议补充 bmc_fsc_debug、bmc_sensor_debug 与故障发生时间",
            }
        )

    if current_full_speed:
        status = "full_speed"
    elif elevated:
        status = "elevated"
    elif pwm:
        status = "normal"
    else:
        status = "unknown"
    return {
        "status": status,
        "current_full_speed": current_full_speed,
        "threshold_percent": FAN_FULL_SPEED_PWM,
        "pwm": pwm,
        "min_pwm": min((item["reading"] for item in pwm), default=None),
        "max_pwm": max((item["reading"] for item in pwm), default=None),
        "explicit_log_hits": explicit_hits,
        "possible_causes": causes,
    }


def build_operational_findings(
    bmc_version: str,
    serial_log: str,
    fsc_log: str,
    sensors: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    sensor_monitor = analyze_sensor_monitor_crash(serial_log)
    redisdb = analyze_redisdb_crash(serial_log)
    fan = analyze_fan_state(sensors, serial_log, fsc_log, sensor_monitor)

    if version_less_than(bmc_version, BMC_IPMIMAIN_SAFE_VERSION):
        findings.append(
            {
                "rule_id": "BMC-FW-001",
                "severity": "warning",
                "title": f"BMC 版本低于 {BMC_IPMIMAIN_SAFE_VERSION}：IPMIMain 内存泄漏风险",
                "description": (
                    f"当前完整版本为 {bmc_version}。该版本范围存在内存泄漏导致 BMC IPMIMain 进程异常的风险；"
                    "在超融合场景中，管理调用失败可能进一步带来上层 OS 挂死风险。"
                ),
                "sensor": "BMC Firmware",
                "event": f"{bmc_version} < {BMC_IPMIMAIN_SAFE_VERSION}",
                "count": 1,
                "first_timestamp": "",
                "latest_timestamp": "",
                "record_ids": [],
                "all_recovered": False,
                "current": True,
                "status_label": "当前版本风险",
                "recommendation": (
                    f"核对兼容性和变更窗口后，将 BMC 升级至 {BMC_IPMIMAIN_SAFE_VERSION} 或更高已验证版本；"
                    "升级前重点监控 IPMIMain 内存/进程状态及超融合管理调用。"
                ),
                "source": "Components/components_info.txt",
                "evidence": f"Manager / BMC / FirmwareVersion = {bmc_version}",
            }
        )

    if sensor_monitor["unrecovered_count"]:
        unrecovered_hits = [hit for hit in sensor_monitor["hits"] if not hit["confirmed_reset_after"]]
        first_hit = unrecovered_hits[0]
        latest_hit = unrecovered_hits[-1]
        findings.append(
            {
                "rule_id": "BMC-PROC-001",
                "severity": "critical",
                "title": "SensorMonitor 收到段错误且未见后续 BMC 复位",
                "description": (
                    "bmc_serial.log 检测到 SensorMonitor 段错误；在最新记录之后未发现 AMI 的 BMC/IPMI "
                    "恢复完成或明确复位标记，"
                    "存在 BMC IPMIMain 进程异常、管理接口调用失败和风扇进入保护态的风险。"
                ),
                "sensor": "BMC SensorMonitor",
                "event": "Segmentation fault without confirmed BMC reset",
                "count": sensor_monitor["unrecovered_count"],
                "first_timestamp": first_hit.get("timestamp", ""),
                "latest_timestamp": latest_hit.get("timestamp", ""),
                "record_ids": [],
                "all_recovered": False,
                "current": True,
                "status_label": "未见复位恢复",
                "recommendation": (
                    "尽快安排 BMC 复位或升级到已修复版本，并在操作前评估业务影响；同步核查 IPMIMain 进程、"
                    "Redfish/IPMI 调用以及超融合上层 OS 状态。若日志可能截断，需结合复位原因日志和现场时间确认。"
                ),
                "source": "Logs/bmc_serial.log",
                "evidence": f"Line {latest_hit['line_number']}: {latest_hit['line']}",
            }
        )
    elif sensor_monitor["count"]:
        frequent = (
            sensor_monitor["count"] > 3
            or sensor_monitor["max_crashes_before_recovery"] > 3
        )
        first_hit = sensor_monitor["hits"][0]
        latest_hit = sensor_monitor["hits"][-1]
        stable_text = _duration_text(sensor_monitor["stable_seconds_after_recovery"])
        stability = f"，恢复后日志继续观察 {stable_text} 未再出现" if stable_text else "，之后未再出现"
        findings.append(
            {
                "rule_id": "BMC-PROC-002",
                "severity": "warning" if frequent else "info",
                "title": (
                    "SensorMonitor/IPMIMain 多次异常，BMC 已自动恢复"
                    if frequent
                    else "SensorMonitor/IPMIMain 曾异常，BMC 已自动恢复"
                ),
                "description": (
                    "检测到 SensorMonitor SIGSEGV，随后出现 AMI 的“BMC or IPMI reboot OK”或明确复位完成标记。"
                    "这与 BMC 在若干次异常后主动恢复、释放累积内存的机制匹配；当前未发现未恢复的段错误，"
                    "因此不按持续高风险处理。"
                ),
                "sensor": "BMC SensorMonitor",
                "event": "Segmentation fault followed by automatic recovery",
                "count": sensor_monitor["count"],
                "first_timestamp": first_hit.get("timestamp", ""),
                "latest_timestamp": latest_hit.get("timestamp", ""),
                "record_ids": [],
                "all_recovered": True,
                "current": False,
                "status_label": "已自动恢复" if not frequent else "已恢复但发生频繁",
                "recommendation": (
                    "当前无需仅因该历史记录立即复位 BMC；继续观察是否再次集中出现。"
                    f"因版本低于 {BMC_IPMIMAIN_SAFE_VERSION} 时仍有内存泄漏风险，建议结合维护窗口升级。"
                ),
                "source": "Logs/bmc_serial.log",
                "evidence": (
                    f"共 {sensor_monitor['count']} 次段错误，形成 {sensor_monitor['recovery_cycle_count']} 个恢复周期，"
                    f"单周期最多 {sensor_monitor['max_crashes_before_recovery']} 次{stability}。"
                ),
            }
        )

    if redisdb["count"]:
        affected_version = version_in_range(
            bmc_version, BMC_REDISDB_AFFECTED_MIN_VERSION, BMC_IPMIMAIN_SAFE_VERSION
        )
        latest_hit = redisdb["hits"][-1]
        first_hit = redisdb["hits"][0]
        unreset = redisdb["unreset_count"] > 0
        findings.append(
            {
                "rule_id": "BMC-PROC-003",
                "severity": "critical" if unreset else "warning",
                "title": (
                    "RedisDBTask 段错误且 BMC 未复位：已知严重风险"
                    if unreset
                    else "RedisDBTask 段错误后 BMC 已复位：仍须完成已知整改"
                ),
                "description": (
                    "bmc_serial.log 检测到 RedisDBTask received SIGSEGV。"
                    + (
                        "当前版本处于 41.16.4x 至 41.16.61 的已知受影响范围。"
                        if affected_version
                        else "该进程段错误本身仍属于 BMC 异常。"
                    )
                    + (
                        "其后未发现 2000- 时间戳，未确认 BMC 已复位，属于必须立即处理的严重风险。"
                        if unreset
                        else "其后发现 2000- 时间戳，表明 BMC 已发生复位；复位只能暂时恢复，已知问题仍然存在，必须整改。"
                    )
                ),
                "sensor": "BMC RedisDBTask",
                "event": "RedisDBTask received SIGSEGV",
                "count": redisdb["count"],
                "first_timestamp": first_hit.get("timestamp", ""),
                "latest_timestamp": latest_hit.get("timestamp", ""),
                "record_ids": [],
                "all_recovered": False,
                "current": unreset,
                "status_label": "未复位，严重风险" if unreset else "已复位，仍须整改",
                "recommendation": (
                    f"将 BMC 升级至 {BMC_IPMIMAIN_SAFE_VERSION}（V62）或以上已验证版本。"
                    "即使日志显示 BMC 已复位，也不能将工单关闭为已恢复；升级前持续监控 BMC 管理接口和业务状态。"
                ),
                "source": "Logs/bmc_serial.log",
                "evidence": (
                    f"RedisDBTask 段错误 {redisdb['count']} 次；"
                    f"已发现复位证据 {redisdb['reset_count']} 次，未发现复位证据 {redisdb['unreset_count']} 次。"
                    f"最近记录 Line {latest_hit['line_number']}: {latest_hit['line']}"
                ),
            }
        )

    if fan["current_full_speed"] or fan["explicit_log_hits"]:
        pwm_text = ", ".join(f"{item['name']}={item['reading']:g}%" for item in fan["pwm"])
        cause_text = "；".join(cause["label"] for cause in fan["possible_causes"])
        findings.append(
            {
                "rule_id": "BMC-FAN-001",
                "severity": "warning",
                "title": "检测到服务器风扇全速或全速控制记录",
                "description": cause_text or "风扇控制日志存在全速记录。",
                "sensor": "Fan Control",
                "event": "All fans at full speed" if fan["current_full_speed"] else "Historical full-speed control log",
                "count": 1,
                "first_timestamp": "",
                "latest_timestamp": "",
                "record_ids": [],
                "all_recovered": not fan["current_full_speed"],
                "current": fan["current_full_speed"],
                "status_label": "当前全速" if fan["current_full_speed"] else "历史控制记录",
                "recommendation": (
                    "依次核查温度阈值、风扇在位/转速、SensorMonitor/IPMIMain、传感器/I2C 通信和当前风扇策略；"
                    "不要仅因噪声大直接更换风扇。"
                ),
                "source": "Runtime/ipmi_dump/sensor.txt; Logs/log/bmc_fsc_debug.txt",
                "evidence": pwm_text or fan["explicit_log_hits"][-1],
            }
        )
    return findings, fan, sensor_monitor, redisdb
