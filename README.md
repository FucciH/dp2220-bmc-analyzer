# DP2220 BMC 日志一键解析工具

面向现网维护与 FAE 场景的本地离线分析工具。当前版本基于真实 DP2220 / AMI 日志样本开发，可自动读取单台日志，也可从一个工单压缩包中发现并分别分析多台服务器。

## 当前能力（MVP v0.1）

- 支持目录、`tar`、`tar.gz`、`tgz`、`zip`、`rar`、`7z`；自动展开工单包内的嵌套 BMC 日志。
- 提取型号、序列号、UUID、BIOS/BMC 版本、BMC IP/MAC、CPU、内存、PCIe、NVMe/存储与 FRU。
- 读取传感器当前值，汇总温度、风扇与异常状态。
- 解析 SEL，过滤在位/启动等噪声事件，合并 Assert/Deassert，生成关键故障链。
- 解码 `curAlarm.log` 当前告警，并用 `sel_detail.txt` 还原 AMI Sensor Number / Event Data 的文字含义。
- 读取 Intel BAFI Crashdump，突出首错 Socket、FRU 优先级和厂商建议。
- 检查完整 BMC 版本；低于 `41.16.62` 时提示 IPMIMain 内存泄漏及超融合上层 OS 风险。
- 检查 `bmc_serial.log` 中 SensorMonitor 段错误，并与 AMI 的 `BMC or IPMI reboot OK`/明确复位标记组成恢复周期：恢复后无复发按低风险历史事件展示，频繁自恢复按警告展示，最后一次仍未恢复才按严重风险展示。
- 检查 `RedisDBTask received SIGSEGV` 已知问题：后续 `2000-` 时间戳视为 BMC 已复位，但仍列为必须升级的整改项；未见复位则列为严重风险。受影响版本为 `41.16.4x` 至 `41.16.61`，处理建议统一为升级至 `41.16.62`（V62）或以上。
- 通过全体风扇 PWM（≥95%）和 FSC 日志判断全速状态，关联过温、风扇失效、SensorMonitor/IPMIMain、传感器通信及高性能策略等可能场景。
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

> RAR/7z 需要系统具备 `bsdtar`、7-Zip 或 `unrar`。macOS 通常自带 `bsdtar`。tar/zip 使用 Python 标准库，无第三方依赖。

## 命令行

```bash
python3 -m bmc_analyzer.cli "/path/to/bmc-log.rar" --open
python3 -m bmc_analyzer.cli "/path/to/unpacked-log" -o output/my-case
```

运行测试：

```bash
python3 -m unittest discover -s tests -v
```

## 报告研判边界

工具会区分“当前告警”“已记录恢复事件”和“历史事件/未见配对恢复”。SEL 中没有 Deassert 并不等于故障当前仍存在；最终结论仍需结合 `curAlarm.log`、传感器值、业务现象和现场复现。BAFI 的 Replace CPU 等建议应按厂商流程交叉检查 CPU、插槽、主板供电及固件后执行。

风扇全速优先以所有可读 `Fan*_PWM` 均达到 95% 为当前证据。常见触发场景包括温度保护、单风扇故障后的冗余补偿、SensorMonitor/IPMIMain 或传感器通信异常后的 Fail-safe、BMC 启动/复位期间的暂态，以及人工高性能策略。仅有高 RPM、但没有 PWM 或机型额定转速时，不直接判定全速，以降低误报。

## H2 演进建议

1. **规则库产品化**：把规则拆成可维护 YAML/JSON，覆盖 CPU/MCA、DIMM、PSU、风扇、NVMe、PCIe AER、RAID、BMC 自身异常。
2. **案例闭环**：每个现场工单沉淀“日志特征 → 根因 → 最终处理”，形成可回归的脱敏样本库。
3. **对比分析**：支持异常机与正常机硬件、固件、传感器、SEL 差异报告。
4. **交付形态**：用 PyInstaller 打包 Windows 单文件 EXE，内部集成经许可的解压组件，实现 FAE 电脑免 Python 使用。
5. **质量指标**：跟踪支持机型数、规则覆盖率、已知案例召回率、误报率、平均定位耗时下降比例。
