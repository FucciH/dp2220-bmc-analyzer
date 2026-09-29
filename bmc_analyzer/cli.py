from __future__ import annotations

import argparse
import datetime as dt
import sys
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional

from .analyzer import analyze_bundle
from .archive import ArchiveError, discover_bundles, materialize_input
from .report import write_index, write_report


def analyze(source: Path, output_dir: Path) -> Dict[str, Any]:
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
        for bundle in bundles:
            report = analyze_bundle(bundle)
            paths = write_report(report, output_dir)
            items.append({"report": report, **paths})
    index = write_index(items, output_dir, source.name)
    return {"index": index, "items": items, "warnings": warnings}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DP2220 / AMI BMC 日志一键解析")
    parser.add_argument("source", type=Path, help="BMC 日志目录或压缩包（tar.gz/zip/rar/7z）")
    parser.add_argument("-o", "--output", type=Path, help="报告输出目录")
    parser.add_argument("--open", action="store_true", help="完成后在浏览器中打开报告")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    output = (args.output or Path.cwd() / "output" / timestamp).expanduser().resolve()
    try:
        result = analyze(args.source, output)
    except (ArchiveError, FileNotFoundError, RuntimeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    print(f"分析完成，共发现 {len(result['items'])} 台服务器。")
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
