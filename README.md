# DP2220 BMC 日志一键解析工具

面向现网维护与 FAE 场景的本地离线分析工具。当前版本基于真实 DP2220 / AMI 日志样本开发，可自动读取单台日志，也可从一个工单压缩包中发现并分别分析多台服务器。

## 当前能力（v0.4.0）

- 支持目录、`tar`、`tar.gz`、`tgz`、`zip`、`rar`、`7z`，以及实际包含 TAR 的 `.gz`；自动展开工单包内的嵌套 BMC 日志，默认最多 6 层。普通资产 JSON 的 gzip 不当作日志包。
- 批量目录逐工单隔离处理：个别包失败不终止整批；同序列号的多次采集分别保存，避免报告覆盖。汇总页分别统计输入、快照和非空序列号，并列出缺原始日志的附件。
- 补读 `.log` / 无扩展名 / `.txt` 的 BIOS 串口；识别明确 DIMM Disabled、Rank Disabled、训练失败，排除通用 Setup 页面和无关 Disable 打印。
- 对比 BIOS 固件版本和 Redfish 资产缓存、同槽位 DIMM 字段；发现不同来源差异时提示核对同步及采集时序，不直接判硬件损坏。
- 读取 BMC meminfo、进程 RSS/VSZ、可写分区和内核 OOM；展示占用最高的进程。低可用内存 / 单进程高 RSS 是工程关注信号，单次采集不直接判泄漏；只读固件分区 100% 不误报。
- 每份报告增加工单取证计划。文件名或输入的故障描述仅选择内存、存储、AC/PSU、风扇、网络、复位、资产、PXE、安全等取证方向，不作为根因证据。
- 提取型号、序列号、UUID、BIOS/BMC 版本、BMC IP/MAC、CPU、内存、PCIe、NVMe/存储与 FRU。
- 读取传感器当前值，汇总温度、风扇与异常状态。
- 解析 SEL，过滤在位/启动等噪声事件，合并 Assert/Deassert，生成关键故障链。
- 解码 `curAlarm.log` 当前告警，并用 `sel_detail.txt` 还原 AMI Sensor Number / Event Data 的文字含义。
- 读取 Intel BAFI Crashdump，突出首错 Socket、FRU 优先级和厂商建议。
- 检查完整 BMC 版本；低于 `41.16.62` 时提示 IPMIMain 内存泄漏及超融合上层 OS 风险。
- 检查 `bmc_serial.log` 中 SensorMonitor 段错误，并与 AMI 的 `BMC or IPMI reboot OK`/明确复位标记组成恢复周期：恢复后无复发按低风险历史事件展示，频繁自恢复按警告展示，最后一次仍未恢复才按严重风险展示。
- 检查 `RedisDBTask received SIGSEGV` 已知问题：后续 `2000-` 时间戳视为 BMC 已复位，但仍列为必须升级的整改项；未见复位则列为严重风险。受影响版本为 `41.16.4x` 至 `41.16.61`，处理建议统一为升级至 `41.16.62`（V62）或以上。
- 关联检查 AC 输入闪断、节点复位、旧版 CPLD 与 IPMIMain/IPMI 调用异常；仅可靠时间窗口内的组合证据提升风险可信度，历史超时或 2000 年未同步时钟不强关联。命中后建议检查双路供电，并将主板 CPLD 升级至 `2.1.5` 或更高版本，最终核对固件配套矩阵。
- 通过全体风扇 PWM（≥95%）和 FSC 日志判断全速状态，关联过温、风扇失效、SensorMonitor/IPMIMain、传感器通信及高性能策略等可能场景。
- 检查 DIMM 数量、料号、容量、频率及 Memory Device Disabled：数量应为 1、2、4、8、12、16、24 或 32 条，并提示按指定槽位重新安装、排查混插和接触不良。
- 盘故障告警会提示补采 Broadcom RAID 卡完整日志，并检查 `maintainpdfailhistory`；若为 `on`，建议按变更流程改为 `off`。
- 识别重复 ECC 记录上限、温度上限越限、Bus Fatal Error、SSL_Cert_Expiry OEM 告警、看门狗复位及 SEL 接近满载；结论保留实际 SEL 时间、记录 ID 和恢复状态。
- PCIe 资产表为空但 RAID 控制器资产仍存在时，提示资产采集/同步信息不完整，并建议对照 BIOS/OS 枚举结果。
- 使用告警清单 V09 的 1,042 组去重传感器/事件等级映射（核对 1,605 条 Assert 行），补充告警处理 V11 的 Efuse 与 BMC 内置分区规则；仅导入等级和名称，不导入模拟命令。
- 报告展示文档规则依据、升级操作前提和 BIOS 串口内存禁用证据；风扇不支持热插拔，RAID 数据风险操作不得为消告警直接执行。
- 输出可离线打开、可打印为 PDF 的 HTML 报告，同时保留 JSON 结构化结果。
- 原始日志只在本机临时目录处理，不会上传；真实日志和输出报告均不纳入 Git。

## 一键图形界面

macOS/Linux：

```bash
./启动BMC日志解析器.command
```

也可直接运行：

```bash
python3 -m bmc_analyzer.gui
```

选择日志压缩包、已解压目录，或包含多台日志压缩包的文件夹，点击“开始一键解析”，完成后会自动打开汇总报告。

安装可选拖拽组件后，可直接从资源管理器拖入一个压缩包或文件夹（支持中文、空格路径）。多个日志包请放在同一文件夹后拖入该文件夹。拖拽只是选择本机文件，不上传日志；未安装组件时仍可用按钮选择。

```bash
python -m pip install -e ".[gui]"
python launch_gui.py
```

## Windows 打包 EXE

在 Windows 安装 python.org 的 64 位 Python（建议 3.11/3.12，包含 Tcl/Tk 和 Python Launcher），在项目目录运行：

```bat
build_windows.bat
```

脚本创建独立构建环境、安装依赖、运行测试，并打包拖拽组件的 TkDnD 资源。成功后得到 `dist\DP2220-BMC-Analyzer.exe`。首次安装构建依赖需要联网，生成后的 EXE 解析日志无需联网；必须在 Windows 构建 Windows EXE，macOS 不能交叉打包。[TkinterDnD2 打包说明](https://pypi.org/project/tkinterdnd2/)、[PyInstaller 使用说明](https://pyinstaller.org/en/stable/usage.html)。

双击 EXE 后拖入日志，或将单个日志拖到 EXE 图标上，再点击“开始一键解析”。EXE 报告默认写入用户主目录下 `Documents\DP2220_BMC_Reports`，完成后会提示完整路径。请以普通用户运行；管理员权限可能阻止从普通权限的资源管理器拖入文件。

ZIP/TAR 无需其他解压软件；RAR/7z 需要本机安装 7-Zip，程序会自动查找 PATH 或 `Program Files\7-Zip\7z.exe`。当前没有捆绑 7-Zip 安装程序。

如果 ZIP 只有故障分析 PPT/PDF、截图等资料，程序会明确提示缺少原始 BMC 日志，并列出文档名称。请重新从 BMC 的“一键日志收集”导出原始日志，不要将 PPT 重命名为日志包。

> RAR/7z 需要系统具备 `bsdtar`、7-Zip 或 `unrar`。macOS 通常自带 `bsdtar`。tar/zip 使用 Python 标准库，无第三方依赖。

## 命令行

```bash
python3 -m bmc_analyzer.cli "/path/to/bmc-log.rar" --open
python3 -m bmc_analyzer.cli "/path/to/unpacked-log" -o output/my-case
python3 -m bmc_analyzer.cli "/path/to/case-folder" -o output/batch
python3 -m bmc_analyzer.cli "/path/to/bmc-log.rar" --issue "OS eth1 丢包，发生于 14:20"
```

运行测试：

```bash
python3 -m unittest discover -s tests -v
```

## 报告研判边界

工具会区分“当前告警”“已记录恢复事件”和“历史事件/未见配对恢复”。SEL 中没有 Deassert 并不等于故障当前仍存在；最终结论仍需结合 `curAlarm.log`、传感器值、业务现象和现场复现。BAFI 的 Replace CPU 等建议应按厂商流程交叉检查 CPU、插槽、主板供电及固件后执行。

当前严重风险标签只由当前严重规则或严重传感器状态支持；严重历史事件仍保留其事件等级，但不单独将设备标为当前严重风险。当前告警用 SEL Record ID 对齐具体传感器，避免一个 DIMM 的告警影响所有同描述 DIMM。无法对齐时保留原始告警，不猜测槽位。

工程阈值：BMC MemAvailable/MemTotal <10% 关注、<3% 严重；单进程 RSS/MemTotal ≥50% 关注；可写分区 ≥90% 关注。这些不是厂商认证故障阈值，不用于自动更换部件。内核 OOM 记录可以确认发生过内存耗尽，不能单独确认泄漏或业务故障根因。Mmc0p1_Usage 等是 BMC 存储分区，不是主机 DIMM，也不是 MEM_Utilization。

风扇全速优先以所有可读 `Fan*_PWM` 均达到 95% 为当前证据。常见触发场景包括温度保护、单风扇故障后的冗余补偿、SensorMonitor/IPMIMain 或传感器通信异常后的 Fail-safe、BMC 启动/复位期间的暂态，以及人工高性能策略。仅有高 RPM、但没有 PWM 或机型额定转速时，不直接判定全速，以降低误报。

## H2 演进建议

维护资料更新说明及待确认事项见 [维护资料规则审阅](docs/maintenance-rule-review.md)。

1. **规则库产品化**：把规则拆成可维护 YAML/JSON，覆盖 CPU/MCA、DIMM、PSU、风扇、NVMe、PCIe AER、RAID、BMC 自身异常。
2. **案例闭环**：每个现场工单沉淀“日志特征 → 根因 → 最终处理”，形成可回归的脱敏样本库。
3. **对比分析**：支持异常机与正常机硬件、固件、传感器、SEL 差异报告。
4. **交付形态**：用 PyInstaller 打包 Windows 单文件 EXE，内部集成经许可的解压组件，实现 FAE 电脑免 Python 使用。
5. **质量指标**：跟踪支持机型数、规则覆盖率、已知案例召回率、误报率、平均定位耗时下降比例。
