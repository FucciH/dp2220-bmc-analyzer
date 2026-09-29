"""Offline, document-backed metadata and operation prerequisites."""

import re
from typing import Dict

from .alarm_catalog import ASSERTION_CATALOG, SOURCE

PARTITION_SENSORS = {"conf_usage", "mmc0p1_usage", "extlog_usage", "bkupconf_usage", "lmedia_usage"}
EFUSE_STATUS_SENSORS = {"efuse_pwrtimeout", "efuse_pwrdrop"}
EFUSE_TEMP_SENSORS = {
    "p12v_cpu0_ss_t", "p12v_cpu1_ss_t", "p12v_ddr5cpu0_t", "p12v_ddr5cpu1_t",
    "p12v_nic_ss_t", "p12v_riser0_ss_t", "p12v_riser1_ss_t", "p12v_fbp_ss_t",
    "p12v_gpu1_ss_t", "p12v_gpu2_ss_t", "p12v_gpu3_ss_t", "p12v_aux_ss_t",
    "p12v_fan0_ss_t", "p12v_fan1_ss_t", "p12v_fan2_ss_t", "p12v_fan3_ss_t",
}


def documented_alarm(sensor: str, event: str) -> Dict[str, str]:
    # SEL prefixes the physical sensor name with its sensor type.
    name = sensor.strip().split()[-1].lower() if sensor.strip() else ""
    description = re.sub(r"\s+", " ", event.strip().replace(" - ", " ")).lower()
    if name in PARTITION_SENSORS | EFUSE_TEMP_SENSORS:
        levels = {"upper non-critical going high": "warning", "upper critical going high": "critical"}
        if description in levels:
            return {"document_severity": levels[description], "rule_reference": "DP2220 BMC 告警处理 V11（2026-07-20），Efuse 温度 / 存储分区使用率告警"}
    if name in EFUSE_STATUS_SENSORS and description == "power supply failure detected":
        return {"document_severity": "critical", "rule_reference": "DP2220 BMC 告警处理 V11，Efuse 告警（0x080202）"}
    for severity, names in ASSERTION_CATALOG.get(description, {}).items():
        if name in names:
            return {"document_severity": severity, "rule_reference": SOURCE}
    return {}


def upgrade_precautions(version: str) -> str:
    """Preconditions, not executable upgrade instructions or a package selection."""
    message = (
        "升级前导出日志及配置，确认维护窗口、业务影响、上电策略和配套固件矩阵；"
        "先单台验证，再批量实施。不要在 BIOS 启动阶段升级 BMC；"
        "烧录开始后禁止断电、整机复位或 BMC 重启。"
        "如需升级前重启 BMC，应先确认升级未开始，并评估管理连接及业务影响。"
    )
    match = re.fullmatch(r"41\.16\.(\d+)", version.strip())
    if not match:
        return message + "当前完整源版本未知或不属于 41.16 系列，须人工核对升级路径，不能套用 Vxx 步骤。"
    build = int(match.group(1))
    if build < 41:
        message += (
            "从 V41 之前升级到 V62 及以上：先双镜像 .ima 开启签名，再双镜像 .hpm，"
            "按指导书不保留配置升级；预先准备 IP、账号和纳管配置恢复方案。"
        )
    elif build <= 57:
        message += (
            "从 V41–V57 升级到 V62 及以上：确认 VNC 非活动，不能保留网络、认证和 SSH 配置；"
            "网络配置丢失后需重新配置 IP 和纳管，提前准备带内或直连恢复通道。"
        )
    elif build == 60:
        message += (
            "从 V60 升级到 V62 及以上：不能保留网络配置，避免继承旧 iptables 策略；"
            "提前准备 IP 和纳管配置恢复通道。"
        )
    elif build < 62:
        message += "指导书未在配置保留约束表单列此源版本，请核对对应版本发布说明，不自动套用其他版本选项。"
    return message
