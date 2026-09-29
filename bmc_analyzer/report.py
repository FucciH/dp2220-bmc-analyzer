from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from . import __version__


HEALTH_LABELS = {"critical": "当前存在严重风险证据", "warning": "发现历史事件 / 需关注项", "normal": "样本未命中明确故障（非健康保证）"}
SEVERITY_LABELS = {"critical": "严重", "warning": "告警", "info": "信息"}
FAN_STATUS_LABELS = {"full_speed": "当前全速", "elevated": "当前高转速", "normal": "当前正常", "unknown": "无法判断"}


def h(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def slug(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
    return cleaned[:100] or "bmc_report"


def _table(rows: Iterable[Dict[str, Any]], preferred: Optional[List[str]] = None, limit: int = 100) -> str:
    data = list(rows)[:limit]
    if not data:
        return '<p class="empty">无数据</p>'
    columns = preferred or list(data[0].keys())
    columns = [column for column in columns if any(str(row.get(column, "")).strip() for row in data)]
    head = "".join(f"<th>{h(column)}</th>" for column in columns)
    body = "".join(
        "<tr>" + "".join(f"<td>{h(row.get(column, ''))}</td>" for column in columns) + "</tr>"
        for row in data
    )
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _diagnosis(report: Dict[str, Any]) -> str:
    bafi = report.get("bafi") or {}
    if bafi:
        socket = bafi.get("First_Error_Occurred_On_Socket", "未知")
        priority = bafi.get("FRU_Replacement_Priority", {})
        actions = []
        if isinstance(priority, dict):
            for component, detail in priority.items():
                action = detail.get("Suggested_actions", "") if isinstance(detail, dict) else str(detail)
                actions.append(f"{component}（{action}）" if action else component)
        target = "、".join(actions) or "CPU 子系统"
        return f"Crashdump/BAFI 将首错定位到 Socket {h(socket)}，FRU 优先级指向 {h(target)}。建议把 CPU/插槽/主板供电作为主线排查。"
    if report["current_alarms"]:
        descriptions = [alarm.get("description") or f"Sensor {alarm.get('SensorNumber', '?')}" for alarm in report["current_alarms"]]
        return "当前告警：" + "、".join(h(item) for item in descriptions) + "。"
    current_rules = [
        item for item in report["findings"] if item.get("rule_id") and item.get("current")
    ]
    if current_rules:
        return "当前规则风险：" + "、".join(h(item["title"]) for item in current_rules) + "。请按证据与建议安排处置。"
    critical = [item for item in report["findings"] if item["severity"] == "critical"]
    if critical:
        return "SEL 中存在严重历史事件，但当前告警表未必仍激活；应结合发生时间和是否复现判断处置优先级。"
    if report["findings"]:
        return "发现需关注的历史事件，当前未形成明确的严重硬件故障证据。"
    return "当前样本中未发现明确的严重故障事件；仍建议结合业务现象和最新日志复核。"


def _finding_cards(findings: List[Dict[str, Any]]) -> str:
    if not findings:
        return '<p class="empty">未命中故障/告警规则。</p>'
    cards = []
    for item in findings:
        if item.get("status_label"):
            state = item["status_label"]
        elif item.get("current"):
            state = "当前告警"
        elif item.get("all_recovered"):
            state = "已记录恢复事件"
        else:
            state = "历史事件 / 未见配对恢复"
        if item.get("evidence"):
            evidence = f"{item.get('source', '')} · {item['evidence']}"
        else:
            evidence = f"{item.get('source', '')} · Record {', '.join(item.get('record_ids', [])[-6:]) or '-'}"
        description = f'<p>{h(item["description"])}</p>' if item.get("description") else ""
        rule_id = f" · {h(item['rule_id'])}" if item.get("rule_id") else ""
        reference = f'<p class="evidence">规则依据：{h(item["rule_reference"])}</p>' if item.get("rule_reference") else ""
        if item.get("document_severity"):
            reference += f'<p class="evidence">文档事件等级：{h(item["document_severity"])}（与诊断处置优先级分别评估）</p>'
        precautions = f'<p><strong>操作前提：</strong>{h(item["operation_precautions"])}</p>' if item.get("operation_precautions") else ""
        supporting = "".join(f'<p class="evidence">BIOS 串口 Line {h(row["line_number"])}：{h(row["line"])}</p>' for row in item.get("supporting_evidence", [])[:10])
        cards.append(
            f'''<article class="finding {h(item['severity'])}">
              <div class="finding-head"><span class="badge">{h(SEVERITY_LABELS[item['severity']])}</span><span class="state">{h(state)}</span></div>
              <h3>{h(item['title'])}</h3>
              <p class="meta">{h(item.get('latest_timestamp', ''))} · 共 {h(item.get('count', 1))} 次{rule_id}</p>
              {description}
              <p><strong>建议：</strong>{h(item.get('recommendation', ''))}</p>
              {precautions}{reference}{supporting}
              <p class="evidence">证据：{h(evidence)}</p>
            </article>'''
        )
    return "".join(cards)


def _timeline(report: Dict[str, Any]) -> str:
    relevant = []
    finding_keys = {(item["sensor"], item["event"]) for item in report["findings"]}
    for event in report["sel"]["events"]:
        if (event["sensor"], event["event"]) in finding_keys:
            relevant.append(event)
    relevant = relevant[-80:]
    if not relevant:
        return '<p class="empty">无显著事件链。</p>'
    items = []
    for event in relevant:
        direction = "触发" if event["direction"].lower().startswith("assert") else "恢复"
        items.append(
            f'<li><time>{h(event["timestamp"])}</time><div><strong>{h(event["sensor"])}</strong>'
            f'<span>{h(event["event"])}</span><em>{h(direction)}</em></div></li>'
        )
    return f'<ol class="timeline">{"".join(items)}</ol>'


def render_report(report: Dict[str, Any]) -> str:
    system = report["system"]
    firmware = report["firmware"]
    inventory = report["inventory"]
    summary = report["summary"]
    health = report["health"]
    ips = [row.get("Address") for row in inventory["network"] if row.get("Address")]
    cpu_model = inventory["cpus"][0].get("Model", "-") if inventory["cpus"] else "-"
    top_temp = report["sensors"]["top_temperatures"][0] if report["sensors"]["top_temperatures"] else None
    temp_value = f"{top_temp['reading']:g} °C · {top_temp['name']}" if top_temp else "-"
    clock_warning = ""
    triage = report.get('triage', {})
    triage_html = '<p class="meta">' + h(triage.get('basis', '')) + '</p>'
    triage_html += '<p>工单线索：' + h(triage.get('issue') or '未提供') + '</p>'
    triage_html += ''.join('<p>'+h(o)+'</p>' for o in triage.get('observations', []))
    triage_html += ''.join('<h3>'+h(p['title'])+'</h3><p>'+h(p['next_steps'])+'</p><p class="meta">'+h(p['precautions'])+'</p>' for p in triage.get('plans', []))
    triage_html += '<p class="meta">'+h(triage.get('conclusion_limit', ''))+'</p>'
    if report["sel"]["invalid_time_count"]:
        clock_warning = f'<div class="notice">数据质量提示：SEL 中有 {report["sel"]["invalid_time_count"]} 条时间为 01/01/2000，通常来自 BMC 时钟尚未同步。事件顺序仍按 Record ID 保留。</div>'
    return f'''<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DP2220 BMC 分析报告 · {h(system.get('SerialNumber', report['bundle_name']))}</title>
<style>
:root{{--bg:#08111f;--panel:#101c2e;--panel2:#15243a;--text:#edf4ff;--muted:#91a4bd;--line:#263850;--accent:#4bc0ff;--ok:#42d392;--warn:#ffbf5b;--bad:#ff667a}}
*{{box-sizing:border-box}} body{{margin:0;background:radial-gradient(circle at 20% -10%,#153354 0,transparent 38%),var(--bg);color:var(--text);font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif}}
.shell{{max-width:1240px;margin:auto;padding:36px 24px 80px}} .hero{{display:flex;justify-content:space-between;gap:28px;align-items:flex-end;margin-bottom:24px}}
.eyebrow{{color:var(--accent);font-weight:700;letter-spacing:.12em;text-transform:uppercase}} h1{{font-size:34px;line-height:1.2;margin:8px 0}} .subtitle,.meta,.evidence,.empty{{color:var(--muted)}}
.health{{padding:10px 16px;border:1px solid;border-radius:999px;font-weight:700;white-space:nowrap}} .health.critical{{color:var(--bad);background:#ff667a14}} .health.warning{{color:var(--warn);background:#ffbf5b14}} .health.normal{{color:var(--ok);background:#42d39214}}
.metrics{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}} .metric,.panel,.finding{{background:linear-gradient(145deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:16px}}
.metric{{padding:18px}} .metric strong{{display:block;font-size:28px}} .metric span{{color:var(--muted)}} .panel{{padding:22px;margin:16px 0}} .panel h2{{margin:0 0 15px;font-size:19px}}
.diagnosis{{font-size:17px;border-left:4px solid var(--accent)}} .notice{{margin:16px 0;padding:12px 16px;border:1px solid #8b6b2d;background:#ffbf5b12;border-radius:12px;color:#ffd899}}
.facts{{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:var(--line);border:1px solid var(--line);border-radius:12px;overflow:hidden}} .fact{{background:var(--panel);padding:14px}} .fact span{{display:block;color:var(--muted);font-size:12px}} .fact strong{{word-break:break-all}}
.findings{{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}} .finding{{padding:18px;border-left:4px solid var(--warn)}} .finding.critical{{border-left-color:var(--bad)}} .finding h3{{font-size:16px;margin:10px 0 3px}} .finding p{{margin:7px 0}} .finding-head{{display:flex;justify-content:space-between}} .badge{{font-weight:700;color:var(--warn)}} .critical .badge{{color:var(--bad)}} .state{{color:var(--muted);font-size:12px}}
details{{border-top:1px solid var(--line);padding:14px 0}} details:first-of-type{{border-top:0}} summary{{cursor:pointer;font-weight:700}} .table-wrap{{overflow:auto;margin-top:12px}} table{{width:100%;border-collapse:collapse;white-space:nowrap}} th,td{{padding:9px 11px;text-align:left;border-bottom:1px solid var(--line)}} th{{position:sticky;top:0;background:#122138;color:#9ccfee}}
.timeline{{list-style:none;padding:0;margin:0}} .timeline li{{display:grid;grid-template-columns:170px 1fr;gap:18px;padding:10px 0;border-bottom:1px solid var(--line)}} .timeline time{{color:var(--muted);font-variant-numeric:tabular-nums}} .timeline span{{margin-left:12px}} .timeline em{{float:right;color:var(--muted);font-style:normal}}
footer{{color:var(--muted);text-align:center;margin-top:28px}} @media(max-width:800px){{.hero{{display:block}}.health{{display:inline-block;margin-top:12px}}.metrics,.facts{{grid-template-columns:repeat(2,1fr)}}.findings{{grid-template-columns:1fr}}.timeline li{{grid-template-columns:1fr;gap:2px}}}} @media print{{body{{background:#fff;color:#111}}.shell{{max-width:none}}.panel,.metric,.finding,.fact{{background:#fff;border-color:#bbb}}.subtitle,.meta,.evidence,.empty,.fact span{{color:#555}}details{{break-inside:avoid}}}}
</style></head><body><main class="shell">
<header class="hero"><div><div class="eyebrow">DP2220 · AMI BMC Analyzer v{h(__version__)}</div><h1>BMC 日志分析报告</h1><div class="subtitle">{h(report['bundle_name'])} · 采集时间 {h(report['collection_time'] or '未知')}</div></div><div class="health {h(health)}">{h(HEALTH_LABELS[health])}</div></header>
<section class="metrics"><div class="metric"><strong>{summary['current_alarm_count']}</strong><span>当前告警</span></div><div class="metric"><strong>{summary['critical_count']}</strong><span>严重发现</span></div><div class="metric"><strong>{summary['warning_count']}</strong><span>需关注项</span></div><div class="metric"><strong>{report['sel']['event_count']}</strong><span>SEL 事件</span></div></section>
<section class="panel diagnosis"><h2>研判结论</h2><p>{_diagnosis(report)}</p></section>{clock_warning}
<section class="panel"><h2>设备基本信息</h2><div class="facts">
<div class="fact"><span>型号 / 序列号</span><strong>{h(system.get('Model','-'))} / {h(system.get('SerialNumber','-'))}</strong></div><div class="fact"><span>BIOS / BMC</span><strong>{h(system.get('BiosVersion') or firmware.get('BIOS Version','-'))} / {h(firmware.get('BMC Full Version') or firmware.get('Firmware Revision','-'))}</strong></div>
<div class="fact"><span>CPU</span><strong>{h(inventory['cpu_count'])} × {h(cpu_model)} · {h(inventory['total_cores'])} 核</strong></div><div class="fact"><span>内存</span><strong>{h(inventory['memory_gib']):s} GiB · {h(inventory['installed_dimm_count'])} 条</strong></div>
<div class="fact"><span>存储设备</span><strong>{h(inventory['storage_count'])}</strong></div><div class="fact"><span>BMC 地址</span><strong>{h(', '.join(ips) or '-')}</strong></div><div class="fact"><span>电源状态</span><strong>{h(system.get('PowerState','-'))}</strong></div><div class="fact"><span>最高温度</span><strong>{h(temp_value)}</strong></div></div></section>
<section class="panel"><h2>故障与告警</h2><div class="findings">{_finding_cards(report['findings'])}</div></section>
<section class="panel"><h2>关键事件链</h2>{_timeline(report)}</section>
<section class="panel"><h2>工单取证与下一步（不作为根因判据）</h2>{triage_html}</section>
<section class="panel"><h2>资产与传感器明细</h2>
<details><summary>当前告警（{len(report['current_alarms'])}）</summary>{_table(report['current_alarms'])}</details>
<details><summary>温度 Top 12</summary>{_table(report['sensors']['top_temperatures'], ['name','reading','unit','status'])}</details>
<details><summary>风扇转速</summary>{_table(report['sensors']['fan_readings'], ['name','reading','unit','status'])}</details>
<details><summary>风扇 PWM / 全速判断</summary>{_table(report['sensors']['fan_analysis']['pwm'], ['name','reading','unit','status'])}<p class="meta">状态：{h(FAN_STATUS_LABELS.get(report['sensors']['fan_analysis']['status'], report['sensors']['fan_analysis']['status']))}；全速阈值：所有可读风扇 PWM ≥ {h(report['sensors']['fan_analysis']['threshold_percent'])}%</p></details>
<details><summary>CPU（{len(inventory['cpus'])}）</summary>{_table(inventory['cpus'])}</details>
<details><summary>DIMM（在位 {inventory['installed_dimm_count']} / 总槽位 {len(inventory['dimms'])}）</summary>{_table(inventory['dimms'], ['DeviceLocator','CapacityMiB','Manufacturer','PartNumber','SerialNumber','OperatingSpeedMhz','State'])}</details>
<details><summary>存储（{len(inventory['storage'])}）</summary>{_table(inventory['storage'], ['Name','Protocol','Model','SerialNumber','MediaType','State'])}</details>
<details><summary>PCIe（{len(inventory['pcie'])}）</summary>{_table(inventory['pcie'])}</details>
<details><summary>BMC 网络</summary>{_table(inventory['network'])}</details>
<details><summary>主机网络资产缓存（禁用 / 未使用端口不自动判故障）</summary>{_table(inventory.get('asset_analysis', {}).get('ports', []))}</details>
<details><summary>BMC 运行态与数据质量</summary><pre>{h(json.dumps({'runtime': report.get('runtime_analysis', {}), 'data_quality': report.get('data_quality', {})}, ensure_ascii=False, indent=2))}</pre></details>
<details><summary>FRU</summary>{_table(inventory['fru'])}</details></section>
<footer>本报告由规则引擎基于 AMI 导出日志生成；“更换部件”类结论应结合现场复现、固件基线和厂商流程最终确认。</footer>
</main></body></html>'''


def write_report(report: Dict[str, Any], output_dir: Path) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    identifier = report["system"].get("SerialNumber") or report["bundle_name"]
    base = slug(str(identifier))
    json_path = output_dir / f"{base}.json"
    html_path = output_dir / f"{base}.html"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    html_path.write_text(render_report(report), encoding="utf-8")
    return {"json": json_path, "html": html_path}


def write_index(items: List[Dict[str, Any]], output_dir: Path, source_name: str) -> Path:
    rows = []
    for item in items:
        report = item["report"]
        system = report["system"]
        rows.append(
            f'<tr><td><a href="{h(item["html"].relative_to(output_dir).as_posix())}">{h(system.get("SerialNumber", report["bundle_name"]))}</a></td>'
            f'<td>{h(system.get("Model", "-"))}</td><td>{h(report["collection_time"] or "-")}</td>'
            f'<td class="{h(report["health"])}">{h(HEALTH_LABELS[report["health"]])}</td>'
            f'<td>{h(report["summary"]["current_alarm_count"])}</td><td>{h(report["summary"]["critical_count"])}</td></tr>'
        )
    index = f'''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BMC 分析结果</title><style>
body{{margin:0;background:#08111f;color:#edf4ff;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif}}main{{max-width:1000px;margin:auto;padding:42px 24px}}h1{{margin-bottom:4px}}p{{color:#91a4bd}}table{{margin-top:24px;width:100%;border-collapse:collapse;background:#101c2e;border:1px solid #263850;border-radius:14px;overflow:hidden}}th,td{{padding:13px;text-align:left;border-bottom:1px solid #263850}}th{{color:#9ccfee}}a{{color:#4bc0ff}}.critical{{color:#ff667a}}.warning{{color:#ffbf5b}}.normal{{color:#42d392}}
</style></head><body><main><div style="color:#4bc0ff;font-weight:700">DP2220 · AMI BMC Analyzer v{h(__version__)}</div><h1>分析完成：{len(items)} 份日志快照</h1><p>来源：{h(source_name)}。同一服务器不同采集包分别保留，不能将快照数量当成服务器台数。点击序列号查看完整报告。</p><table><thead><tr><th>序列号</th><th>型号</th><th>采集时间</th><th>健康结论</th><th>当前告警</th><th>严重发现（含历史）</th></tr></thead><tbody>{''.join(rows)}</tbody></table></main></body></html>'''
    path = output_dir / "index.html"
    path.write_text(index, encoding="utf-8")
    return path


def write_batch_index(cases, items, output_dir, source_name):
    """Batch coverage includes failures/attachments; never call missing data healthy."""
    from collections import Counter
    output_dir.mkdir(parents=True, exist_ok=True)
    snapshots_index = write_index(items, output_dir, source_name)
    snapshots_index.replace(output_dir / 'snapshots.html')
    counts = dict(Counter(c['status'] for c in cases))
    serials = {i['report']['system'].get('SerialNumber') for i in items} - {None, ''}
    manifest = {'version': __version__, 'source': source_name,
                'totals': {'inputs': len(cases), 'statuses': counts, 'snapshots': len(items), 'unique_serials': len(serials)}, 'cases': cases}
    (output_dir / 'batch.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    labels = {'ok': '已解析 BMC 快照', 'needs_raw_logs': '需补原始 BMC 日志', 'failed': '解压 / 解析失败'}
    rows = []
    for case in cases:
        links = ' '.join('<a href="'+h(s['html'])+'">'+h(s['serial'] or '快照')+'</a>' for s in case['snapshots'])
        warnings = ''.join('<p>'+h(w)+'</p>' for w in case['warnings'])
        plan = ''.join('<p><strong>'+h(p['title'])+'</strong>：'+h(p['next_steps'])+'</p><p>'+h(p['precautions'])+'</p>' for p in case['triage']['plans'])
        rows.append('<tr><td>'+h(case['source'])+'</td><td>'+h(labels.get(case['status'], case['status']))+'</td><td>'+links+'<details><summary>取证计划 / 处理提示</summary>'+warnings+plan+'</details></td></tr>')
    content = f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>全量 BMC 日志分析 v{h(__version__)}</title>
<style>body{{font:15px/1.6 system-ui;margin:32px;color:#17324b;background:#f5f8fc}}table{{border-collapse:collapse;width:100%;background:white}}th,td{{border:1px solid #d6e0ec;padding:12px;vertical-align:top}}td:first-child{{width:30%;overflow-wrap:anywhere}}a{{color:#006db1}}details{{margin-top:10px}}summary{{cursor:pointer}}h1{{font-size:27px}}</style>
<h1>全量日志分析 v{h(__version__)}</h1><p>来源：{h(source_name)}；{len(cases)} 个输入，{len(items)} 份 BMC 快照，{len(serials)} 个非空设备序列号。</p>
<p>已解析 {counts.get('ok',0)}；需补原始日志 {counts.get('needs_raw_logs',0)}；失败 {counts.get('failed',0)}。重复快照分别保留，附件不当作健康服务器。</p>
<p>文件名仅选择取证方向，不证明故障或根因。<a href="snapshots.html">全部快照及诊断报告</a></p>
<table><thead><tr><th>输入 / 工单</th><th>覆盖状态</th><th>报告与下一步</th></tr></thead><tbody>{''.join(rows)}</tbody></table></html>'''
    path = output_dir / 'index.html'
    path.write_text(content, encoding='utf-8')
    return path
