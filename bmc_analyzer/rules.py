from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Tuple

from .maintenance import PARTITION_SENSORS, EFUSE_STATUS_SENSORS, documented_alarm, upgrade_precautions


BMC_IPMIMAIN_SAFE_VERSION = "41.16.62"
BMC_REDISDB_AFFECTED_MIN_VERSION = "41.16.40"
CPLD_AC_LOST_SAFE_VERSION = "2.1.5"
FAN_FULL_SPEED_PWM = 95.0
VALID_DIMM_COUNTS = (1, 2, 4, 8, 12, 16, 24, 32)


CRITICAL_PATTERNS = (
    r"\bierr\b",
    r"caterr",
    r"frb2",
    r"hang in post",
    r"uncorrectable",
    r"non[- ]recoverable",
    r"thermal trip",
    r"machine check.*fatal",
    r"bus fatal error",
    r"upper critical going high",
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
    r"correctable ecc logging limit reached",
    r"upper non-critical going high",
    r"ssl_cert_expiry",
    r"log almost full",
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
    catalog = documented_alarm(sensor, event)
    if catalog:
        # Capacity is an informational event in the catalog, but still needs
        # an analyst reminder to preserve diagnostic evidence.
        if "log almost full" in content or "log full" in content:
            return "warning"
        severity = catalog["document_severity"]
        return "ignore" if severity == "ok" else severity
    if any(re.search(pattern, content) for pattern in CRITICAL_PATTERNS):
        return "critical"
    if any(re.search(pattern, content) for pattern in WARNING_PATTERNS):
        return "warning"
    if any(re.search(pattern, event.lower()) for pattern in IGNORE_PATTERNS):
        return "ignore"
    return "info"


def recommendation(sensor: str, event: str) -> str:
    content = f"{sensor} {event}".lower()
    name = sensor.strip().split()[-1].lower() if sensor.strip() else ""
    if name in PARTITION_SENSORS:
        return "先导出可获得的日志，核对分区使用率、日志轮转、临时文件和 Flash 读写状态。确认维护窗口及管理连接影响后可按厂商流程冷重启 BMC；仍偏高则补采全量日志并联系技术支持。不得自动删除日志、配置或分区文件，也不能仅凭使用率判定 Flash 损坏。"
    if name in EFUSE_STATUS_SENSORS:
        return "核对 MB CPLD1 与整机软件包配套关系，尤其升级后首次出现时。告警处理 V11 提到使用软件 V66 及以上包的配套 MB CPLD1，但不提供其数值版本映射，不能将 V66 当作 CPLD 版本或将 2.1.5 视为已满足此条件。先取得固件配套矩阵；如需整机 AC 重新上电，先保存日志、迁移业务并批准停机窗口，不可直接对现网拔电。"
    if "ssl_cert_expiry" in content:
        return "核对 BMC 时间/NTP、证书有效期及升级前版本和配置保留记录。用户指南指出从 V50 及之前跨到 V50 之后时保留旧认证配置可能产生有效期告警（最大支持 10 年）；不能仅凭 SEL 确认此原因。确实到期则更新有效证书；涉及重新升级时先核对升级指导书的版本约束，勿直接沿用维护宝典的网络保留选项。"
    if "log almost full" in content:
        return "先导出并保留完整 SEL，再核对日志容量和覆盖策略；检查重复事件来源，避免关键故障证据被覆盖。"
    if name in {"mem_utilization", "cpu_utilization"}:
        return "这是 BMC 自身资源利用率记录，不是主机 DIMM 容量或 OS CPU 告警。对齐串口时间与 BMC 复位，核对当前 meminfo/进程 RSS、CPU/线程及管理接口负载；单个历史越限或进程 VSZ 不能确诊泄漏。受影响低版本按已知问题升级整改，保留故障前后连续运行态数据。"
    if "drive fault" in content or "predictive failure" in content:
        return "按告警盘位收集 Broadcom RAID 控制器完整事件和 PD/VD 状态，核对盘序列号、介质错误、背板及 SAS 线缆；检查 maintainpdfailhistory，on 按变更流程改 off。BMC SEL 不能直接定位盘本体根因，禁止为清告警初始化或 Clear Foreign。"
    if "bus non-fatal error" in content or "bus correctable error" in content:
        return "对齐 OS PCIe AER、BIOS 串口与 SEL，定位 BDF/上游链路、Riser 和设备驱动固件；关注持续计数和业务影响，单个可纠错/非致命事件不直接要求换件。"
    if "bus fatal error" in content:
        return "导出同时间 CPU Crashdump/BAFI、BIOS 和 OS PCIe AER/MCE 日志，定位首错设备与总线路径；核查相关 PCIe 卡、Riser、连接及固件兼容性。"
    if "correctable ecc logging limit reached" in content:
        return "记录报错 DIMM 槽位和序列号，保存 BIOS/MRC 与 OS ECC/MCE 日志及实际错误计数。维护宝典与故障处理指南要求安排维护窗口更换对应 DIMM；同时核对混插和安装顺序，更换后复测，仍告警则联系技术支持。涉及插拔先迁移业务、关机并断开所有电源，采取防静电措施。"
    if "frb2" in content or "hang in post" in content:
        return "检查 CPU 安装、供电、BIOS/微码与主板状态；优先结合同时间 Crashdump/BAFI 首错定位，处理后冷启动复测。"
    if "ierr" in content or "caterr" in content or "machine check" in content:
        return "导出并核对 Crashdump/BAFI；按首错 Socket 排查 CPU、主板插槽和供电，保留 PPIN/时间戳供研发复核。"
    if "watchdog" in content or "timer expired" in content:
        return "先确认触发阶段：BIOS/POST 查硬件和启动异常；OS Load 查系统引导；SMS/OS 查设置看门狗的软件及其响应。补采 KVM/BIOS 串口和 OS 日志；不能只归因于硬件，也不要未经业务确认关闭看门狗。"
    if re.search(r"\bfan\d*|fan_redundancy", content):
        return "核查风扇在位、前后转子转速、异物及槽位接触。DP2220 风扇不支持热插拔：先安排维护窗口、迁移业务、关机并断开所有电源，待扇叶停止并采取防静电措施后插拔/交叉测试；故障随风扇则换风扇，固定槽位则排查主板。不得为降噪盲目手动降速。"
    if "configuration error" in content:
        return "核对 CPU/内存拓扑、BIOS 配置和固件兼容矩阵；结合 POST Code 与前序复位原因复查。"
    if "ac lost" in content or "redundancy lost" in content or "power supply" in content:
        return "检查对应 PSU、电源线、PDU 与输入电压；若已恢复，仍建议核对同时间机房供电事件。"
    if "memory" in content or "dimm" in content:
        return "记录 DIMM 槽位与序列号，检查插接和兼容性；累计可纠错或出现不可纠错错误时安排更换。"
    if "thermal" in content or "temperature" in content:
        return "检查风道、风扇、散热器安装与环境进风温度，确认温度恢复后再进行压力测试。"
    return "结合事件时间、对应传感器和相邻 SEL 记录进行现场复核。"


def _case_rule(sensor: str, event: str) -> Dict[str, str]:
    """Decode concrete sample signatures without inferring root cause from case names."""
    content = f"{sensor} {event}".lower()
    name = sensor.strip().split()[-1].lower() if sensor.strip() else ""
    if name in PARTITION_SENSORS and documented_alarm(sensor, event):
        return {
            "rule_id": "BMC-STORAGE-001",
            "description": "BMC 内置存储分区使用率越限可能影响配置保存、日志写入、固件上传和配置备份。此处为分区容量告警，不是服务器硬盘介质故障。",
        }
    if name in EFUSE_STATUS_SENSORS and documented_alarm(sensor, event):
        return {
            "rule_id": "POWER-EFUSE-001",
            "description": "检测到板内 Efuse 供电异常事件，需区分 MB CPLD1 配套问题与板内电源故障。不能将该事件直接认定为外部 AC 闪断或 PSU 本体损坏。",
        }
    if "ssl_cert_expiry" in content:
        return {
            "rule_id": "BMC-CERT-001",
            "description": "SSL_Cert_Expiry 传感器上报告警；AMI 的通用 OEM 事件文字没有直接说明证书状态。需核对证书有效期与 BMC 时间，现有事件不能区分真实到期、时钟异常或升级后误告警。",
            "rule_reference": "DP2220 BMC 用户指南 V18，SSL 认证；BMC 告警处理 V11，SSL 证书有效期告警",
        }
    if "correctable ecc logging limit reached" in content:
        return {
            "rule_id": "MEM-ECC-001",
            "description": "同一 DIMM 达到可纠错 ECC 日志记录限制。报告统计的是 SEL 事件条数，不等于实际 ECC 次数；持续重复记录需要结合 BIOS/OS 错误计数和交叉测试定位。",
            "rule_reference": "DP2220 服务器维护宝典 V10，内存 CE 报错；故障处理指南 V07，内存告警处理",
        }
    if "temperature" in content and re.search(r"upper (?:non-critical|critical) going high", content):
        return {
            "rule_id": "THERMAL-001",
            "description": "温度传感器记录上限越限。历史越限可能触发风扇保护提速；若已出现 Deassert，表示该事件有恢复记录。是否导致 CPU 保护下电还需 Thermal Trip 或下电原因等额外证据。",
        }
    if "bus fatal error" in content:
        return {
            "rule_id": "PCIE-BUS-001",
            "description": "SEL 检测到 Bus Fatal Error，需要定位首错总线或设备。仅此事件无法直接确定 CPU、PCIe 卡或 Riser 中哪一项故障。",
        }
    if "watchdog" in content:
        return {
            "rule_id": "RESET-WDT-001",
            "description": "检测到看门狗事件。Power cycle/Hard reset 等动作描述可提示复位机制；即使同秒有 Deassert，也不能据此认定业务挂死的根因已解决。应结合 OS、超融合监控和前序硬件事件分析。",
            "rule_reference": "DP2220 BMC 告警处理 V11，Watchdog2 告警及不同启动阶段排查",
        }
    if "log almost full" in content:
        return {
            "rule_id": "BMC-SEL-001",
            "description": "SEL 存在 Log almost full 事件，关键证据可能因容量限制而丢失；需保存日志并检查重复事件及覆盖策略。",
        }
    return {}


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
    alarms = list(current_alarms)
    description_sensors = {}
    for e in events:
        description_sensors.setdefault(e["event"].lower(), set()).add(e["sensor"])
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
            item.update(_case_rule(event["sensor"], event["event"]))
            catalog = documented_alarm(event["sensor"], event["event"])
            if catalog:
                if item.get("rule_reference"):
                    catalog["rule_reference"] = item["rule_reference"] + "；" + catalog["rule_reference"]
                item.update(catalog)
            grouped[key] = item
        item["count"] += 1
        item["latest_timestamp"] = event["timestamp"]
        item["record_ids"].append(event["record_id"])
        item["all_recovered"] = item["all_recovered"] and bool(event.get("recovered"))
        if any(a.get("description", "").lower() == event["event"].lower() and
               (a.get("sensor") == event["sensor"] if a.get("sensor") else len(description_sensors[event["event"].lower()]) == 1)
               for a in alarms):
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


def analyze_ac_input_cpld_risk(
    events: List[Dict[str, Any]], serial_log: str, firmware: Dict[str, str]
) -> Dict[str, Any]:
    """Correlate AC-loss, node-reset and AMI/IPMI failure evidence on old CPLD."""
    ac_events = [
        event for event in events
        if "ac lost" in f"{event.get('sensor', '')} {event.get('event', '')}".lower()
    ]
    ac_assertions = [
        event for event in ac_events
        if str(event.get("direction", "")).lower().startswith("assert")
    ]
    ac_recoveries = [
        event for event in ac_events
        if str(event.get("direction", "")).lower().startswith("deassert")
    ]
    reset_events = [
        event for event in events
        if (
            "system boot initiated" in f"{event.get('sensor', '')} {event.get('event', '')}".lower()
            or "warm reset" in str(event.get("event", "")).lower()
        )
        and str(event.get("direction", "")).lower().startswith("assert")
    ]
    cpld_versions = {
        key: firmware.get(key, "")
        for key in ("MB CPLD1 Version", "MB CPLD2 Version")
        if firmware.get(key)
    }
    old_cpld = any(version_less_than(value, CPLD_AC_LOST_SAFE_VERSION) for value in cpld_versions.values())

    session_timeout = re.compile(
        r"Attempt to send command on unstarted session|socket may have possible timed out",
        re.IGNORECASE,
    )
    sensor_failure = re.compile(r"Error in Getting Num of Sensor", re.IGNORECASE)
    write_protect_hang = re.compile(
        r"CPLD.{0,80}write.?protect.{0,80}(?:hang|timeout|stuck|fail)", re.IGNORECASE
    )
    session_hits = [line for line in serial_log.splitlines() if session_timeout.search(line)]
    sensor_hits = [line for line in serial_log.splitlines() if sensor_failure.search(line)]
    direct_hits = [line.strip()[:800] for line in serial_log.splitlines() if write_protect_hang.search(line)]
    management_abnormal = len(session_hits) >= 5 or len(sensor_hits) >= 5 or bool(direct_hits)

    def event_time(value):
        try:
            result = datetime.strptime(value, '%m/%d/%Y %H:%M:%S')
            return result if result.year > 2000 else None
        except (ValueError, TypeError):
            return None

    def serial_time(line):
        match = re.search(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?', line)
        if not match:
            return None
        try:
            result = datetime.fromisoformat(match.group().replace('Z', '+00:00')).replace(tzinfo=None)
            return result if result.year > 2000 else None
        except ValueError:
            return None

    correlated = []
    timed_abnormal = [(serial_time(line), line) for line in session_hits + sensor_hits]
    for ac in ac_assertions:
        start = event_time(ac.get('timestamp'))
        if start is None:
            continue
        resets = [event for event in reset_events if (moment := event_time(event.get('timestamp'))) is not None and 0 <= (moment-start).total_seconds() <= 180]
        abnormal = [line for moment,line in timed_abnormal if moment is not None and 0 <= (moment-start).total_seconds() <= 600]
        if resets:
            correlated.append({'ac_timestamp': ac.get('timestamp'), 'reset_timestamp': resets[0].get('timestamp'), 'management_hits_in_window': len(abnormal), 'management_evidence': abnormal[:3]})
    correlated_abnormal = any(item['management_hits_in_window'] >= 5 for item in correlated)
    if direct_hits and ac_assertions:
        confidence = "direct"
    elif correlated_abnormal and old_cpld:
        confidence = "high"
    elif ac_assertions and (reset_events or old_cpld):
        confidence = "medium"
    else:
        confidence = "none"
    return {
        "matched": confidence != "none",
        "confidence": confidence,
        "ac_lost_count": len(ac_assertions),
        "ac_recovery_count": len(ac_recoveries),
        "node_reset_count": len(reset_events),
        "cpld_versions": cpld_versions,
        "old_cpld": old_cpld,
        "session_timeout_count": len(session_hits),
        "sensor_failure_count": len(sensor_hits),
        "direct_write_protect_hits": direct_hits,
        "management_abnormal": management_abnormal,
        "correlated_windows": correlated,
        "correlated_management_abnormal": correlated_abnormal,
        "time_correlation_note": "按导出本地时间近似关联 AC 后 3 分钟节点启动、10 分钟管理异常；需现场核对 SEL 与串口时区。无可靠时间则不提升可信度。",
    }


def analyze_memory_configuration(
    dimms: List[Dict[str, Any]], events: List[Dict[str, Any]], host_uart: str = ""
) -> Dict[str, Any]:
    _pair_recovery(events)
    installed = [item for item in dimms if _numeric_threshold(item.get("CapacityMiB")) not in (None, 0)]
    disabled_events = [
        event for event in events
        if "memory device disabled" in str(event.get("event", "")).lower()
        and str(event.get("direction", "")).lower().startswith("assert")
    ]
    disabled_slots = sorted({str(event.get("sensor", "")).split()[-1] for event in disabled_events})

    def values(field: str) -> List[str]:
        return sorted({str(item.get(field, "")).strip() for item in installed if str(item.get(field, "")).strip()})

    manufacturers = [value for value in values("Manufacturer") if value.lower() not in {"oem", "unknown", "na"}]
    part_numbers = values("PartNumber")
    capacities = values("CapacityMiB")
    speeds = values("OperatingSpeedMhz")
    mixed_fields = []
    if len(manufacturers) > 1:
        mixed_fields.append("品牌")
    if len(part_numbers) > 1:
        mixed_fields.append("料号/型号")
    if len(capacities) > 1:
        mixed_fields.append("容量")
    if len(speeds) > 1:
        mixed_fields.append("运行频率")
    return {
        "installed_count": len(installed),
        "valid_count": len(installed) in VALID_DIMM_COUNTS,
        "valid_counts": list(VALID_DIMM_COUNTS),
        "manufacturers": manufacturers,
        "part_numbers": part_numbers,
        "capacities_mib": capacities,
        "operating_speeds_mhz": speeds,
        "mixed_fields": mixed_fields,
        "mixed": bool(mixed_fields),
        "disabled_event_count": len(disabled_events),
        "disabled_slots": disabled_slots,
        "disabled_all_recovered": bool(disabled_events) and all(event.get("recovered") for event in disabled_events),
        "host_uart_evidence": [
            {"line_number": i, "line": line[:600]}
            for i, line in enumerate(host_uart.splitlines(), 1)
            if re.search(r"\bDIMM\s*(?:DIMM)?[01][0-7][01].*(?:disabled|training.*fail)|\bPOR\b.*(?:error|fail)|population.*(?:error|fail)|\bMRC\b.*training.*fail", line, re.I)
        ][:30],
    }


def build_memory_findings(analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    slots = ", ".join(analysis["disabled_slots"]) or "未定位"
    if analysis["disabled_event_count"]:
        findings.append({
            "rule_id": "MEM-TOPO-001",
            "severity": "warning",
            "title": "检测到内存被禁用记录",
            "description": (
                "SEL 存在 Memory Device Disabled。常见原因包括未按指定 DIMM 槽位顺序安装、"
                "内存未插紧/接触不良，以及不同品牌、频率或容量混插；也需结合 MRC/ECC 记录排除 DIMM 本体故障。"
            ),
            "sensor": "Memory / DIMM topology",
            "event": "Memory Device Disabled",
            "count": analysis["disabled_event_count"],
            "first_timestamp": "", "latest_timestamp": "", "record_ids": [],
            "all_recovered": analysis.get("disabled_all_recovered", False), "current": False,
            "status_label": "已记录恢复，仍需核对容量" if analysis.get("disabled_all_recovered") else "禁用记录，当前状态待核实",
            "recommendation": (
                f"关机断电后检查并重新插拔相关 DIMM（涉及槽位：{slots}）；按 DP2220 内存插槽规则重新布置。"
                "整机内存数量应为 1、2、4、8、12、16、24 或 32 条，并优先使用同品牌、同料号、同容量、同频率内存。"
                "先保存历史告警，检查 Logs/log/hostsystemuart 的 disable/POR/训练失败打印；"
                "一条故障内存可能连带禁用同 CPU 的其他内存，不应逐槽直接换件。"
                "跨 CPU 交叉 DIMM，故障随条则处理 DIMM，固定槽位则进一步检查 CPU/主板。"
                "涉及插拔应迁移业务、关机并断开所有电源，采取防静电措施；调整后冷启动复测。"
            ),
            "source": "Runtime/ipmi_dump/sel.txt; Components/components_info.txt",
            "evidence": f"Memory Device Disabled {analysis['disabled_event_count']} 次；涉及 {slots}",
            "rule_reference": "DP2220 服务器维护宝典 V10，内存被禁用告警；告警清单 V09（禁用为 warning）",
            "supporting_evidence": analysis.get("host_uart_evidence", []),
        })
    if not analysis["valid_count"] and analysis["installed_count"]:
        findings.append({
            "rule_id": "MEM-TOPO-002", "severity": "warning",
            "title": f"当前仅识别到 {analysis['installed_count']} 条内存，不符合支持的数量组合",
            "description": "当前识别数量不在 1、2、4、8、12、16、24、32 条范围内。识别数量不等于物理安装数量，可能是故障或资产不完整的结果，不能仅凭数量确认插法错误。",
            "sensor": "DIMM Inventory", "event": "Unsupported recognized DIMM count", "count": 1,
            "first_timestamp": "", "latest_timestamp": "", "record_ids": [], "all_recovered": False,
            "current": True, "status_label": "识别数量异常，插法待核实",
            "recommendation": "核对实际安装数量与 BMC/BIOS 识别数量，按对应数量的指定槽位图重新安装；重点检查缺失槽位并重新插拔。",
            "source": "Components/components_info.txt",
            "evidence": f"识别 {analysis['installed_count']} 条；允许数量 {', '.join(map(str, analysis['valid_counts']))}",
        })
    if analysis["mixed"]:
        details = "、".join(analysis["mixed_fields"])
        findings.append({
            "rule_id": "MEM-MIX-001", "severity": "warning",
            "title": f"检测到内存{details}不一致，存在混插风险",
            "description": "混插可能导致训练降频、MRC 报错、部分 DIMM 被禁用或资产识别异常。Manufacturer 为 OEM 时以 PartNumber/容量/运行频率作为补充判断。",
            "sensor": "DIMM Inventory", "event": "Mixed DIMM configuration", "count": 1,
            "first_timestamp": "", "latest_timestamp": "", "record_ids": [], "all_recovered": False,
            "current": True, "status_label": "当前混插风险",
            "recommendation": "核对兼容性清单，统一内存品牌、料号、容量和频率；按 CPU 通道及指定槽位对称安装，调整后冷启动复测。",
            "source": "Components/components_info.txt",
            "evidence": f"料号={analysis['part_numbers']}；容量MiB={analysis['capacities_mib']}；频率MHz={analysis['operating_speeds_mhz']}",
        })
    return findings


def build_inventory_findings(
    component_tables: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    pcie_tables = [table for table in component_tables if table["label"].lower() == "pcie device info"]
    controller_rows = [
        row for table in component_tables if table["label"].lower() == "storage device info"
        for row in table["rows"]
        if re.search(r"megaraid|raidstorage|sas controller", f"{row.get('Name', '')} {row.get('Model', '')}", re.I)
    ]
    if not pcie_tables or any(table["rows"] for table in pcie_tables) or not controller_rows:
        return []
    return [{
        "rule_id": "ASSET-PCIE-001", "severity": "warning",
        "title": "PCIe 资产表为空，但存储控制器资产存在",
        "description": "同一日志包存在 RAID/存储控制器资产，而 PCIE Device Info 表没有条目，提示 PCIe 资产采集或同步信息不完整。需对照 BIOS/OS 实际枚举结果定位。",
        "sensor": "PCIe Inventory", "event": "Empty PCIe inventory with storage controller present",
        "count": 1, "first_timestamp": "", "latest_timestamp": "", "record_ids": [],
        "all_recovered": False, "current": True, "status_label": "当前资产信息不完整",
        "recommendation": "对比 BIOS 和 OS PCIe 枚举、BMC 页面与 Redfish 资产，补采启动及资产同步日志；核对 BIOS/BMC 兼容版本。若 OS/BIOS 同样无法识别，再检查插接、Riser、槽位配置和供电。",
        "source": "Components/components_info.txt",
        "evidence": "PCIE Device Info=0 条；控制器=" + ", ".join(row.get("Model", row.get("Name", "")) for row in controller_rows),
    }]


def analyze_storage_events(
    events: List[Dict[str, Any]], raid_context: Dict[str, Any]
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    _pair_recovery(events)
    fault_events = [
        event for event in events
        if str(event.get("direction", "")).lower().startswith("assert")
        and re.search(r"drive\s+fault|predictive\s+failure|disk.*(?:fault|fail)", f"{event.get('sensor', '')} {event.get('event', '')}", re.I)
    ]
    setting = raid_context.get("maintainpdfailhistory", "unknown")
    analysis = {
        "fault_event_count": len(fault_events),
        "fault_slots": sorted({event.get("sensor", "") for event in fault_events}),
        "broadcom_log_found": bool(raid_context.get("broadcom_log_found")),
        "maintainpdfailhistory": setting,
    }
    if not fault_events:
        return [], analysis
    severity = "critical" if str(setting).lower() == "on" else "warning"
    setting_text = "未在 BMC 日志中找到" if setting == "unknown" else str(setting)
    finding = {
        "rule_id": "DISK-RAID-001", "severity": severity,
        "title": "检测到硬盘故障告警，需补充 Broadcom RAID 卡日志",
        "description": (
            "BMC SEL 只反映盘位故障状态，通常不包含 RAID 控制器的完整事件、介质错误、预测故障计数及阵列上下文，"
            "不能仅凭 BMC 日志判定硬盘、背板、线缆或 RAID 卡根因。"
        ),
        "sensor": "Disk / Broadcom RAID", "event": "Drive fault requires controller evidence",
        "count": len(fault_events), "first_timestamp": fault_events[0].get("timestamp", ""),
        "latest_timestamp": fault_events[-1].get("timestamp", ""),
        "record_ids": [event.get("record_id", "") for event in fault_events],
        "all_recovered": all(event.get("recovered") for event in fault_events),
        "current": str(setting).lower() == "on",
        "status_label": "RAID 设置风险，需处理" if str(setting).lower() == "on" else "盘位故障记录，需补采 RAID 日志",
        "recommendation": (
            "请现场收集 Broadcom RAID 卡完整日志（含控制器事件、PD/VD 状态及错误计数），并检查 maintainpdfailhistory。"
            "若该开关为 on，建议按变更流程改为 off；同时核对告警盘位、序列号、阵列状态、背板和 SAS 线缆，勿仅依据 BMC Drive Fault 直接换盘。"
            "补采 SMART 及介质错误信息；Foreign/uBad 必须结合原阵列配置和数据恢复方案评估，"
            "禁止仅为清告警直接 Clear Foreign、uBad 改 uGood、清 PreservedCache 或初始化/擦盘；先备份数据并由存储工程师确认。"
        ),
        "rule_reference": "DP2220 服务器维护宝典 V10，硬盘类问题；高危操作场景 V02，RAID 和硬盘误操作高风险项；maintainpdfailhistory 为 FAE 已确认规则",
        "source": "Runtime/ipmi_dump/sel.txt; Broadcom RAID controller log",
        "evidence": f"盘故障 Assert {len(fault_events)} 次；maintainpdfailhistory={setting_text}；Broadcom日志={'已发现' if analysis['broadcom_log_found'] else '未发现'}",
    }
    return [finding], analysis


def build_operational_findings(
    bmc_version: str,
    serial_log: str,
    fsc_log: str,
    sensors: List[Dict[str, Any]],
    events: List[Dict[str, Any]] = None,
    firmware: Dict[str, str] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    sensor_monitor = analyze_sensor_monitor_crash(serial_log)
    redisdb = analyze_redisdb_crash(serial_log)
    fan = analyze_fan_state(sensors, serial_log, fsc_log, sensor_monitor)
    ac_cpld = analyze_ac_input_cpld_risk(events or [], serial_log, firmware or {})

    if ac_cpld["matched"]:
        high_risk = ac_cpld["confidence"] in {"high", "direct"}
        versions = ", ".join(f"{key}={value}" for key, value in ac_cpld["cpld_versions"].items()) or "未读取到"
        symptoms = []
        if ac_cpld["node_reset_count"]:
            symptoms.append(f"节点启动/复位记录 {ac_cpld['node_reset_count']} 条")
        if ac_cpld["management_abnormal"]:
            symptoms.append(
                f"IPMI 会话超时 {ac_cpld['session_timeout_count']} 条、传感器获取失败 {ac_cpld['sensor_failure_count']} 条"
            )
        if fan["current_full_speed"] or fan["explicit_log_hits"]:
            symptoms.append("伴随风扇全速证据")
        findings.append(
            {
                "rule_id": "BMC-POWER-001",
                "severity": "critical" if high_risk else "warning",
                "title": "AC Lost 与管理异常的关联证据，需核查 CPLD 已知风险" if high_risk else "检测到 AC Lost，需排查输入闪断及 CPLD 版本",
                "description": (
                    "检测到 AC Lost 与节点复位、旧版 CPLD 及 IPMI 管理调用异常的组合证据。"
                    "该场景可能因 AC 输入闪断触发 CPLD 的 AC Lost 处理，并使写保护流程卡住；"
                    "BMC 前端页面可能仍可访问，但 IPMIMain 异常会导致正确账号密码也无法登录，并可能伴随风扇全速。"
                    if high_risk else
                    "检测到电源 AC Lost。现有证据尚不足以确认 CPLD 写保护卡住，需结合节点复位、BMC 登录和风扇状态复核。"
                ),
                "sensor": "AC Input / Mainboard CPLD / IPMIMain",
                "event": "AC input transient correlated with node reset and BMC management abnormality",
                "count": ac_cpld["ac_lost_count"],
                "first_timestamp": ac_assertions[0].get("timestamp", "") if (ac_assertions := [event for event in (events or []) if "ac lost" in f"{event.get('sensor', '')} {event.get('event', '')}".lower() and str(event.get('direction', '')).lower().startswith('assert')]) else "",
                "latest_timestamp": ac_assertions[-1].get("timestamp", "") if ac_assertions else "",
                "record_ids": [event.get("record_id", "") for event in ac_assertions],
                "all_recovered": False,
                "current": False,
                "status_label": "时间关联风险，当前状态待核实" if high_risk else "历史 AC 记录，待核实关联",
                "recommendation": (
                    "检查机房 AC 输入、PDU 和电源线，确保服务器两路供电稳定且来自可靠供电路径；"
                    f"将主板 CPLD 升级至 {CPLD_AC_LOST_SAFE_VERSION} 或更高版本。"
                    "若已出现 BMC 登录失败或风扇全速，应按维护窗口处置 BMC/IPMIMain，并在升级后复测登录、IPMI/Redfish 和风扇控制。"
                ),
                "source": "Runtime/ipmi_dump/sel.txt; Components/firmware_info.txt; Logs/bmc_serial.log",
                "evidence": (
                    f"AC Lost {ac_cpld['ac_lost_count']} 次；CPLD {versions}；同窗节点启动 {len(ac_cpld['correlated_windows'])} 组；"
                    "跨时间历史记录不能用于确认同一次故障。"
                    + ("；".join(symptoms) if symptoms else "未检出管理异常伴随证据")
                ),
            }
        )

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
    for item in findings:
        if "升级" in item.get("recommendation", ""):
            item["operation_precautions"] = upgrade_precautions(bmc_version)
            item["rule_reference"] = "FAE 已确认故障规则；操作前提参考 DP2220 服务器软件升级指导书 V20（2026-09-08）"
        if item.get("rule_id") == "BMC-FAN-001":
            item["operation_precautions"] = "DP2220 风扇不支持热插拔。任何插拔/更换须安排停机维护、断开所有电源并采取防静电措施；不可未经热设计确认强制降低转速。"
            item["rule_reference"] = "DP2220 BMC 告警处理 V11，风扇告警；BMC 用户指南 V18，风扇控制模式"
    return findings, fan, sensor_monitor, redisdb, ac_cpld
