"""Additional evidence readers. They do not execute commands from log files."""

import gzip
import json
import re
from pathlib import Path


MAX_JSON_BYTES = 10_000_000


def read_inventory(root):
    for relative in ('Configuration/conf/redfish/bios/inventory.json', 'Configuration/conf/redfish/bios/inventory.json.gz'):
        path = root / relative
        if not path.is_file():
            continue
        try:
            opener = gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rb') as stream:
                raw = stream.read(MAX_JSON_BYTES + 1)
            if len(raw) > MAX_JSON_BYTES:
                return {}, relative, '资产 JSON 超过 10 MB 读取上限，未用于诊断'
            data = json.loads(raw)
            if isinstance(data, dict):
                return data, relative, ''
        except (OSError, EOFError, ValueError) as exc:
            return {}, relative, f'资产 JSON 无法读取：{type(exc).__name__}'
    return {}, '', ''


def read_uart(root):
    folder = root / 'Logs/log'
    for name in ('hostsystemuart.log', 'hostsystemuart', 'hostsystemuart.txt'):
        path = folder / name
        if path.is_file() and path.stat().st_size:
            return path.read_text(errors='replace'), str(path.relative_to(root))
    return '', ''


def _finding(rule, title, description, recommendation, source, evidence, severity='warning', current=False):
    return {
        'rule_id': rule, 'severity': severity, 'title': title, 'description': description,
        'recommendation': recommendation, 'source': source, 'evidence': evidence,
        'sensor': rule, 'event': title, 'count': 1, 'record_ids': [],
        'first_timestamp': '', 'latest_timestamp': '', 'current': current,
        'all_recovered': False, 'status_label': '采集时证据' if current else '证据差异 / 需核实',
    }


def asset_evidence(data, dimms, firmware, source):
    systems = data.get('Systems', [])
    sy = systems[0] if isinstance(systems, list) and systems and isinstance(systems[0], dict) else {}
    cached_mem = sy.get('Memory', [])
    cached_mem = [row for row in cached_mem if isinstance(row, dict)] if isinstance(cached_mem, list) else []
    cached_bios = sy.get('BiosVersion', '')
    live_bios = firmware.get('BIOS Version', '')
    findings = []
    def normalized(value):
        match = re.search(r'(\d+)\.(\d+)\.(\d+)', str(value))
        return tuple(map(int, match.groups())) if match else None
    if normalized(cached_bios) and normalized(live_bios) and normalized(cached_bios) != normalized(live_bios):
        findings.append(_finding('ASSET-SYNC-001', 'BIOS 版本在不同导出来源中不一致',
            '固件信息与 BIOS/Redfish 资产缓存版本不一致，可能存在资产同步滞后、采集时序差异或升级后的旧缓存；不能据此确认硬件损坏。',
            '对比 BIOS Setup、BMC 页面和 Redfish 实时版本；保留升级与主机启动时间，确认主机完成 POST 后重新收集日志。不要仅为刷新资产直接重刷固件或恢复出厂设置。',
            'Components/firmware_info.txt; '+source, f'固件导出 BIOS={live_bios}；资产缓存 BIOS={cached_bios}'))
    cached_by_slot = {str(row.get('DeviceLocator', '')): row for row in cached_mem if row.get('DeviceLocator')}
    differences = []
    for row in dimms:
        slot = str(row.get('DeviceLocator', row.get('Name', '')))
        cached = cached_by_slot.get(slot)
        if cached is None:
            continue
        for field in ('CapacityMiB', 'SerialNumber', 'PartNumber'):
            a, b = str(row.get(field, '')).strip(), str(cached.get(field, '')).strip()
            if a and b and a != b:
                differences.append(f'{slot} {field}: 清单={a}，缓存={b}')
    if differences:
        findings.append(_finding('ASSET-SYNC-002', 'DIMM 清单与资产缓存存在字段差异',
            '同槽位容量/序列号/料号在两个导出来源中不同。可能涉及更换后的旧缓存或采集时序差异；当前证据不能直接认定缺条或内存本体故障。',
            '按槽位核对 BIOS、OS 与现场实物序列号/容量，记录内存变更及启动时间；重新采集后对比。先区分识别故障与展示缓存问题，再决定是否停机插拔。',
            'Components/components_info.txt; '+source, '；'.join(differences[:10])))
    ports = []
    for chassis in data.get('Chassis', []) if isinstance(data.get('Chassis'), list) else []:
        if not isinstance(chassis, dict):
            continue
        for adapter in chassis.get('NetworkAdapters', []) if isinstance(chassis.get('NetworkAdapters'), list) else []:
            if not isinstance(adapter, dict):
                continue
            for port in adapter.get('Ports', []) if isinstance(adapter.get('Ports'), list) else []:
                if isinstance(port, dict):
                    ports.append({'adapter': adapter.get('Id', ''), 'port': port.get('Name', port.get('Id', '')), 'link': port.get('LinkStatus', ''), 'enabled': port.get('InterfaceEnabled'), 'state': port.get('Status', {}).get('State', '') if isinstance(port.get('Status'), dict) else ''})
    return findings, {'source': source, 'bios_version': cached_bios, 'memory': cached_mem, 'ports': ports, 'field_differences': differences}


def runtime_evidence(root):
    folder = root / 'Runtime/rtos_dump'
    def text(name):
        path = folder / name
        return path.read_text(errors='replace') if path.is_file() else ''
    mem = {k: int(v) for k,v in re.findall(r'^(\w+):\s+(\d+)\s+kB', text('meminfo'), re.M)}
    total, available = mem.get('MemTotal'), mem.get('MemAvailable')
    available_pct = round(available * 100 / total, 1) if total and available is not None and 0 <= available <= total else None
    process = None
    processes = {}
    header = None
    for line in text('ps_info.log').splitlines():
        fields = line.split()
        if 'RSS' in fields and 'VSZ' in fields and 'COMMAND' in fields:
            header = fields
            continue
        if 'PID' in fields and 'RSS' not in fields:
            header = None
        if not header:
            continue
        values = line.split(None, len(header)-1)
        if len(values) < len(header):
            continue
        row = dict(zip(header, values))
        try:
            parsed = {'pid': row.get('PID'), 'rss_kib': int(row['RSS']), 'vsz_kib': int(row['VSZ']), 'cpu_percent': float(row.get('%CPU', 0)), 'state': row.get('STAT', ''), 'command': row.get('COMMAND', '')[:300]}
            processes[parsed['pid']] = parsed
            if re.search(r'(?:^|/)IPMIMain(?:\s|$)', parsed['command']):
                process = parsed
        except (ValueError, KeyError):
            pass
    top_rss = sorted(processes.values(), key=lambda p: p['rss_kib'], reverse=True)[:5]
    writable = {'/conf', '/bkupconf', '/extlog', '/mnt/mmc0p1', '/usr/local/lmedia', '/var'}
    partitions = {}
    for line in text('df_info.log').splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[-1] in writable and re.fullmatch(r'\d+%', fields[-2]):
            partitions[fields[-1]] = int(fields[-2][:-1])
    findings = []
    if available_pct is not None and available_pct < 10:
        findings.append(_finding('BMC-RUNTIME-001', '采集时 BMC 可用内存偏低',
            '按 MemAvailable/MemTotal 评估可用内存，低于 10% 为本工具的工程关注阈值，不是厂商故障阈值。单个采集点不能确认内存泄漏，也不是主机 DIMM 容量不足。',
            '补采连续 meminfo 与 IPMIMain VmRSS/CPU/线程数，核对管理接口超时与调用频率；低版本按已知问题整改。维护窗口前保存日志，禁止在固件烧录中复位 BMC。',
            'Runtime/rtos_dump/meminfo; Runtime/rtos_dump/ps_info.log', f'BMC 可用内存={available_pct}%；IPMIMain={process}', 'critical' if available_pct < 3 else 'warning', True))
    if total and top_rss and top_rss[0]['rss_kib'] / total >= 0.5:
        dominant = top_rss[0]
        percent = round(dominant['rss_kib'] * 100 / total, 1)
        findings.append(_finding('BMC-RUNTIME-004', 'BMC 单进程占用超过一半物理内存，需观察趋势',
            '按进程 RSS 与 BMC MemTotal 比较，50% 为工程关注阈值，不是厂商故障阈值。指出当前主要占用进程，不能凭单次数据确诊内存泄漏，也不能将其当成主机脏内存根因。',
            '补采该进程连续 RSS、线程数、运行时长及管理接口/资产轮询负载，对照正常同版本机器；核对 OOM 与管理异常时间。未明确进程归属与版本缺陷前，不直接杀进程或指定额外固件修复版本。',
            'Runtime/rtos_dump/ps_info.log; Runtime/rtos_dump/meminfo', f"{dominant['command']} RSS={dominant['rss_kib']} KiB，占 BMC 物理内存 {percent}%", 'warning', True))
    full = {mount: pct for mount,pct in partitions.items() if pct >= 90}
    if full:
        findings.append(_finding('BMC-RUNTIME-002', 'BMC 可写分区占用偏高',
            '仅检查配置、日志和介质等可写分区。只读固件根分区及 /usr/local/www 显示 100% 不作为故障。90% 是工程关注阈值，需结合 SEL 和文件系统状态复核。',
            '保存日志并检查轮转、临时文件和 Flash 读写；勿自动删除配置或清空分区，持续偏高联系技术支持。',
            'Runtime/rtos_dump/df_info.log', str(full), 'warning', True))
    oom = [line[:500] for line in text('dmesg_info.log').splitlines() if re.search(r'Out of memory:|oom-kill:|Killed process \d+.*IPMIMain', line, re.I)]
    if oom:
        findings.append(_finding('BMC-RUNTIME-003', 'BMC 内核存在 OOM 记录',
            'BMC 内核记录过内存耗尽；日志可能为历史记录，需核对发生时间和复位前后状态，不等于已经定位泄漏进程。',
            '补采 OOM 前后的进程 RSS 与调用负载，核对被终止进程和 BMC 版本，保存串口及内核日志。',
            'Runtime/rtos_dump/dmesg_info.log', '；'.join(oom[:5])))
    return findings, {'memory_kib': mem, 'available_percent': available_pct, 'ipmimain': process, 'top_rss_processes': top_rss, 'writable_partition_percent': partitions, 'oom_lines': oom[:10], 'note': 'RSS 是驻留内存，VSZ 是虚拟地址空间；不可将 VSZ 直接视为实际占用或泄漏。'}


def uart_findings(text, source):
    clean = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', text)
    hits = [(i,line[:600]) for i,line in enumerate(clean.splitlines(),1) if re.search(r'\bDIMM\s*(?:DIMM)?[01][0-7][01].*(?:Disabled|training.*fail|configuration error)|\bMRC\b.*(?:fatal|training failed)', line, re.I)]
    if not hits:
        return []
    finding = _finding('MEM-TRAIN-001', 'BIOS 串口存在 DIMM 禁用/训练异常证据',
        'BIOS 串口明确记录内存异常，比仅依赖文件名或缺条数量更有定位价值；但 Rank Disabled 本身仍不能区分插法、接触、条故障与 CPU/槽位故障。',
        '按打印槽位保存 MRC 及训练记录，核对实际根数与 POR 插法和混插情况；在停机断开所有电源、防静电后跨 CPU 交叉 DIMM，确认故障随条还是固定槽位。',
        source, '；'.join(f'Line {i}: {line}' for i,line in hits[:10]))
    finding['count'] = len(hits)
    return [finding]
