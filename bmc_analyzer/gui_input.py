"""GUI input helpers; no desktop window is needed to test them."""

import sys
from pathlib import Path
from typing import Callable, Iterable

from .archive import is_archive


def dropped_path(data: str, splitlist: Callable[[str], Iterable[str]]) -> Path:
    paths = tuple(splitlist(data))
    if len(paths) != 1:
        raise ValueError("一次请拖入一个日志压缩包或文件夹；批量分析请拖入包含多个日志包的文件夹。")
    return validated_source(Path(paths[0]))


def validated_source(path: Path) -> Path:
    path = path.expanduser().resolve()
    if not path.exists():
        raise ValueError("路径不存在或无法访问，请检查文件是否已下载到本机。")
    if not path.is_dir() and not (path.is_file() and is_archive(path)):
        raise ValueError("请选择日志文件夹或 tar/tar.gz/tgz/zip/rar/7z 压缩包。PPT、PDF 和截图不是原始 BMC 日志。")
    return path


def output_base() -> Path:
    # Frozen apps may start in a read-only installation directory or System32.
    if getattr(sys, "frozen", False):
        return Path.home() / "Documents" / "DP2220_BMC_Reports"
    return Path.cwd() / "output"
