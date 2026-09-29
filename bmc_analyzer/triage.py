"""Issue-directed evidence plans, distinct from fault detection rules.

Case names only select investigation topics; they never assert a root cause.
"""
import re


PLANS = (
    ('memory', r'内存|DIMM|\bMRC\b|\bECC\b|memory|脏页', '内存识别 / RAS',
     '核对实装根数、槽位照片及 BIOS/OS/BMC 三方容量；补采 BIOS/MRC、OS EDAC/MCE/rasdaemon 和报错地址。混插、禁用与硬件故障分别判断。仅 BMC 内存利用率告警不是主机 DIMM 故障。',
     'POR 指定槽位图尚未完整集成，不能自动给出插槽顺序；插拔须停机断开全部电源并防静电。'),
    ('storage', r'硬盘|磁盘|\bdisk\b|\braid\b|\bNVMe\b|\bSAS\b|\bHBA\b|\bLVM\b|识别.*盘|容量', '存储 / RAID / NVMe',
     '收集 Broadcom RAID 控制器事件、PD/VD 状态、盘位与序列号、SMART/介质错误；检查 maintainpdfailhistory，on 按变更流程改 off。NVMe 另采 OS nvme list / error-log / smart-log 与 PCIe AER；HBA 另采驱动和固件版本。BMC 资产表不能替代阵列事件或证明实际缺盘。',
     '保留原阵列配置并核对备份；禁止仅为清告警初始化、擦盘、Clear Foreign、清 PreservedCache 或 uBad 改 uGood。'),
    ('power', r'掉电|断电|供电|电源|AC[_ ]?Lost|PSU|无法上电|不开机', 'AC 输入 / PSU / 下电',
     '对齐节点、BMC、PDU/UPS 时区和时间；补采两路 AC 输入与 PDU/UPS 闪断记录、PSU 指示灯及功率负载，确认两路真正独立供电。结合前序 Thermal Trip、Watchdog、OS 关机记录区分掉电与软件复位。AC Lost 已知场景检查输入并按配套矩阵升级 CPLD 至 2.1.5 或更高。',
     'BMC 网页正常不代表 IPMI 正常；同期采集登录/IPMI 返回码、风扇 PWM 和串口写保护证据，不能将历史超时直接拼成 CPLD hang。'),
    ('fan', r'风扇|噪音|噪声|全速|fan|高温|超温|温度|散热', '风扇 / 散热保护',
     '在症状发生时同步采集全部风扇 PWM/RPM、进风口与 CPU 温度、传感器不可读记录及 fsc 日志；核对机房环境、风道和加装卡策略。采集时正常不能排除间歇性全速；高 RPM 不等于 100% PWM。',
     '禁止为降噪盲目手动降速；风扇不支持热插拔，维护须停机断开全部电源。'),
    ('network', r'网络|网卡|网口|掉包|丢包|packet|bond|eth\d|网断|ping|pingloss|disconnected|不可达|防火墙|日志.*(?:接收|收不到)|接收.*日志|无法.*登录|not.?reachable|BMCnot', '网络 / 管理可达性',
     '先区分主机业务网卡、OS Bond 与 BMC 管理口，三者不可混用。故障时从管理网同时记录 ping、HTTPS/IPMI 错误码；补采交换机端口 CRC/丢包/链路、OS ip -s link / ethtool、Bond 状态和驱动固件。日志接收问题另查目的 IP/协议/端口、时间和两端抓包。',
     '空 bond0、未使用端口 LinkDown 或管理禁用端口不自动判故障；防火墙更改前确认安全策略，不自动清空规则。'),
    ('reset', r'挂死|宕机|重启|复位|死机|关机|hang|watchdog|restart|reboot', '复位 / OS 挂死时间链',
     '给出业务中断准确时间与时区，对齐 SEL、BMC 串口、Crashdump 和 OS journal/dmesg/MCE；确认复位由看门狗、AC、热保护还是 OS 发起。BMC 复位与主机重启必须分开，已复位不等于已消除已知版本缺陷。',
     '补采超融合调用频率与管理接口超时；先保存故障现场，禁止未经业务批准直接复位现网节点。'),
    ('asset', r'资产|没刷新|不刷新|不同步|未刷新|BIOS版本|PCIE|PCIe|枚举|容量.*(?:显示|识别)', '资产缓存 / 枚举',
     '对比 BIOS Setup、OS 实际枚举、BMC/Redfish 实时查询与本包 inventory.json；记录固件升级、部件更换和 POST 时间，区分缓存展示问题与实际设备识别失败。仅展示缺项不能直接换件。',
     '不要仅为更新显示直接重刷固件、恢复出厂或更换部件。'),
    ('boot', r'PXE|安装系统|引导|启动失败|boot|装.*(?:系统|OS)', '启动 / PXE / 安装',
     '补采失败阶段 KVM 截图、完整 BIOS 串口、BootOrder/UEFI 与网卡 PXE 配置、DHCP/TFTP/HTTP 服务和抓包；核查 VLAN 与部署端镜像。BootEntries/重启事件不证明 PXE 的故障原因。',
     '只读取配置；更改启动模式或安装系统前确认原系统和数据备份。'),
    ('security', r'攻击|安全|证书|认证|SSL|certificate', '安全 / 证书 / 审计',
     '核对 BMC NTP 与证书有效期、账号角色、认证日志和失败访问源，保留访问时间与网络安全设备记录；证书事件不等于遭到攻击，资产采集包不等于安全审计日志。',
     '日志可能含 IP、序列号和账号等敏感信息，离线保存，不上传公开仓库。'),
)


def build_triage(issue='', report=None):
    report = report or {}
    plans = [{'topic': key, 'title': title, 'next_steps': steps, 'precautions': caution}
             for key, pattern, title, steps, caution in PLANS if issue and re.search(pattern, issue, re.I)]
    if not plans:
        plans = [{'topic': 'general', 'title': '补充故障现场与时间线',
                  'next_steps': '填写实际症状、发生时间/时区、是否持续及近期变更；补采故障时完整 BMC 日志、BIOS/KVM 与 OS 日志。若只有文档或截图，请另导出原始 AMI 日志包。',
                  'precautions': '未命中规则不等于服务器健康；缺少证据时不自动给出换件结论。'}]
    observations = []
    inventory = report.get('inventory', {})
    if inventory:
        observations.append(f"本次识别内存 {inventory.get('installed_dimm_count', 0)} 条 / {inventory.get('memory_gib', 0)} GiB，存储资产 {inventory.get('storage_count', 0)} 条；不等同于现场预期实装数量。")
    runtime = report.get('runtime_analysis', {})
    if runtime.get('available_percent') is not None:
        observations.append(f"采集时 BMC 可用内存 {runtime['available_percent']}%；单点值无法证明或排除持续泄漏。")
    if runtime.get('ipmimain'):
        p = runtime['ipmimain']
        observations.append(f"采集时 IPMIMain RSS={p['rss_kib']} KiB，VSZ={p['vsz_kib']} KiB；VSZ 不应直接当成实际内存占用。")
    if runtime.get('top_rss_processes'):
        p = runtime['top_rss_processes'][0]
        observations.append(f"采集时最高 RSS 进程：{p['command']}，RSS={p['rss_kib']} KiB；需连续采样判断增长趋势。")
    fan = report.get('sensors', {}).get('fan_analysis', {})
    if fan:
        observations.append(f"采集时风扇判断={fan.get('status', 'unknown')}，阈值 PWM≥{fan.get('threshold_percent', 95)}%；历史全速现象需故障时证据。")
    missing = report.get('data_quality', {}).get('missing_core_files', [])
    if missing:
        observations.append('关键导出文件缺失：' + '、'.join(missing))
    return {'issue': issue, 'basis': '故障描述/文件名仅用于选择取证方向，不作为故障或根因证据。',
            'observations': observations, 'plans': plans,
            'conclusion_limit': '未命中与本工单症状直接相关的规则时，只给出取证计划，不能宣称已定位根因或确认正常。'}
