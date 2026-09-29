from __future__ import annotations

import argparse
import datetime as dt
import sys
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional

from .analyzer import analyze_bundle
from .archive import ArchiveError, discover_bundles, materialize_input, is_archive
from .report import write_index, write_report, write_batch_index
from .triage import build_triage


def _analyze_one(source: Path, output_dir: Path, issue: str = "") -> Dict[str, Any]:
    items: List[Dict[str, Any]] = []
    warnings: List[str] = []
    with materialize_input(source) as materialized:
        roots, warnings = materialized
        bundles = []
        seen = set()
        for root in roots:
            for bundle in discover_bundles(root):
                resolved = bundle.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    bundles.append(bundle)
        if not bundles:
            detail = f"；{warnings[0]}" if warnings else ""
            documents = sorted({
                p.name for root in roots for p in root.rglob("*")
                if p.is_file() and p.suffix.lower() in {".pptx", ".ppt", ".pdf", ".docx", ".xlsx"}
            })
            if documents:
                detail += (
                    "\n压缩包/目录中发现文档：" + "、".join(documents[:5])
                    + "。故障分析 PPT、截图或维护文档不能替代原始 BMC 日志。"
                    "\n请从 BMC 的一键日志收集页面导出完整日志包，或选择含 Components 和 Runtime/ipmi_dump（或 Logs）的已解压目录。"
                )
            raise RuntimeError(
                "未识别到 AMI BMC 日志：目录中既没有已解压日志，也没有可成功解压的支持包。" + detail
            )
        for number, bundle in enumerate(bundles, 1):
            try:
                report = analyze_bundle(bundle, issue or source.name)
                # Preserve every snapshot, including repeated serial numbers.
                paths = write_report(report, output_dir / f"snapshot-{number:03d}")
            except (OSError, ValueError, RuntimeError) as exc:
                warnings.append(f"快照 {bundle.name} 解析失败：{exc}")
                continue
            items.append({"report": report, **paths})
        if not items:
            raise RuntimeError('已找到 BMC 日志，但全部快照解析失败：' + '；'.join(warnings))
    index = write_index(items, output_dir, source.name)
    return {"index": index, "items": items, "warnings": warnings}


def input_cases(source: Path) -> List[Path]:
    source = source.expanduser().resolve()
    if not source.is_dir():
        return [source]
    raw = discover_bundles(source)
    if source in raw:
        return [source]
    archives = sorted(p for p in source.rglob('*') if p.is_file() and is_archive(p)
                      and not any(root in p.parents for root in raw))
    return archives + raw or [source]


def analyze(source: Path, output_dir: Path, issue: str = "", progress=None) -> Dict[str, Any]:
    source = source.expanduser().resolve()
    cases = input_cases(source)
    if len(cases) == 1:
        return _analyze_one(cases[0], output_dir, issue or source.name)
    items, warnings, records = [], [], []
    for number, path in enumerate(cases, 1):
        label = str(path.relative_to(source))
        if progress:
            progress(f"正在分析 {number}/{len(cases)}：{label}")
        record = {'number': number, 'source': label, 'status': 'ok', 'snapshots': [], 'warnings': []}
        try:
            result = _analyze_one(path, output_dir / f'case-{number:03d}', issue or label)
            items.extend(result['items'])
            record['snapshots'] = [dict(serial=i['report']['system'].get('SerialNumber', ''),
                                        html=i['html'].relative_to(output_dir).as_posix()) for i in result['items']]
            record['warnings'] = result['warnings']
        except (ArchiveError, OSError, RuntimeError, ValueError, EOFError) as exc:
            record['status'] = 'needs_raw_logs' if '未识别到 AMI BMC 日志' in str(exc) else 'failed'
            record['warnings'] = [str(exc)]
        record['triage'] = build_triage(issue or label)
        records.append(record)
        warnings.extend(f"{label}: {w}" for w in record['warnings'])
    index = write_batch_index(records, items, output_dir, source.name)
    return {'index': index, 'items': items, 'warnings': warnings, 'cases': records}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DP2220 / AMI BMC 日志一键解析")
    parser.add_argument("source", type=Path, help="BMC 日志目录或压缩包（tar.gz/zip/rar/7z）")
    parser.add_argument("-o", "--output", type=Path, help="报告输出目录")
    parser.add_argument("--open", action="store_true", help="完成后在浏览器中打开报告")
    parser.add_argument("--issue", default="", help="实际故障描述（只选择取证方向，不当作故障证据）")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    output = (args.output or Path.cwd() / "output" / timestamp).expanduser().resolve()
    try:
        result = analyze(args.source, output, args.issue, progress=lambda text: print(text, flush=True))
    except (ArchiveError, FileNotFoundError, RuntimeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    print(f"分析完成，共发现 {len(result['items'])} 份日志快照（可能包含同一服务器多次采集）。")
    for item in result["items"]:
        report = item["report"]
        serial = report["system"].get("SerialNumber", report["bundle_name"])
        print(f"- {serial}: {report['health']} -> {item['html']}")
    for warning in result.get("warnings", []):
        print(f"警告：{warning}", file=sys.stderr)
    print(f"汇总报告：{result['index']}")
    if args.open:
        webbrowser.open(result["index"].as_uri())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
