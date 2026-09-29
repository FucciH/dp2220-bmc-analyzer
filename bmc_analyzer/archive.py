from __future__ import annotations

import contextlib
import os
import re
import stat
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Iterator, List, Tuple


ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".tar", ".zip", ".rar", ".7z")


class ArchiveError(RuntimeError):
    pass


def is_archive(path: Path) -> bool:
    name = path.name.lower()
    if any(name.endswith(suffix) for suffix in ARCHIVE_SUFFIXES):
        return True
    # Several AMI support bundles are named .gz although they contain TAR.
    if name.endswith('.gz'):
        try:
            return tarfile.is_tarfile(path)
        except (OSError, EOFError):
            return False
    return False


def _listing_name(value: str) -> str:
    """bsdtar quotes non-ASCII bytes as octal in some macOS locales."""
    parts = re.split(r'(\\[0-7]{3})', value)
    raw = b''.join(bytes([int(part[1:], 8)]) if re.fullmatch(r'\\[0-7]{3}', part) else part.encode('utf-8') for part in parts)
    return raw.decode('utf-8', errors='replace')


def _prepare_extracted_tree(root: Path) -> None:
    """Normalize only derived files so read-only archive modes cannot break cleanup."""
    if not root.is_symlink():
        root.chmod(root.stat().st_mode | stat.S_IRWXU)
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(directory) / name
            if not path.is_symlink():
                extra = stat.S_IRWXU if path.is_dir() else stat.S_IRUSR | stat.S_IWUSR
                path.chmod(path.stat().st_mode | extra)


def _safe_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    candidate = PurePosixPath(normalized)
    windows = PureWindowsPath(normalized)
    return not candidate.is_absolute() and not windows.drive and not windows.root and ".." not in candidate.parts


def _extract_zip(source: Path, destination: Path) -> None:
    with zipfile.ZipFile(source) as archive:
        for item in archive.infolist():
            if not _safe_member(item.filename):
                raise ArchiveError(f"压缩包包含不安全路径: {item.filename}")
        archive.extractall(destination)


def _extract_tar(source: Path, destination: Path) -> None:
    with tarfile.open(source, "r:*") as archive:
        members = archive.getmembers()
        for item in members:
            if not _safe_member(item.name) or not (item.isfile() or item.isdir()):
                raise ArchiveError(f"压缩包包含不安全成员: {item.name}")
        if sys.version_info >= (3, 12):
            archive.extractall(destination, members=members, filter="data")
        else:
            archive.extractall(destination, members=members)


def _external_extractor() -> List[str]:
    if shutil.which("bsdtar"):
        return ["bsdtar"]
    if shutil.which("7z"):
        return ["7z"]
    if os.name == "nt":
        for directory in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
            if directory:
                executable = Path(directory) / "7-Zip" / "7z.exe"
                if executable.is_file():
                    return [str(executable)]
    if shutil.which("unrar"):
        return ["unrar"]
    raise ArchiveError("RAR/7z 解压需要 bsdtar、7-Zip 或 unrar；请安装其中之一。")


def _extract_external(source: Path, destination: Path) -> None:
    tool = _external_extractor()[0]
    name = Path(tool).stem.lower()
    if name == "bsdtar":
        listing = subprocess.run(
            [tool, "-tf", str(source)], capture_output=True, text=True, errors="replace"
        )
        if listing.returncode != 0:
            raise ArchiveError(listing.stderr.strip() or f"无法读取 {source.name}")
        for name in listing.stdout.splitlines():
            if not _safe_member(_listing_name(name)):
                raise ArchiveError(f"压缩包包含不安全路径: {name}")
        command = [tool, "-xf", str(source), "-C", str(destination)]
    elif name == "7z":
        listing = subprocess.run([tool, "l", "-slt", "-ba", str(source)], capture_output=True, text=True, errors="replace")
        if listing.returncode != 0:
            raise ArchiveError(listing.stderr.strip() or "无法读取压缩包目录")
        for line in listing.stdout.splitlines():
            if line.startswith("Path = ") and not _safe_member(line[7:]):
                raise ArchiveError(f"压缩包包含不安全路径: {line[7:]}")
            if line.startswith(("Symbolic Link = ", "Hard Link = ")) and line.split(" = ", 1)[1].strip():
                raise ArchiveError("压缩包包含链接成员，已拒绝解压")
        command = [tool, "x", "-y", f"-o{destination}", str(source)]
    else:
        command = [tool, "x", "-o+", str(source), str(destination)]
    result = subprocess.run(command, capture_output=True, text=True, errors="replace")
    if result.returncode != 0:
        raise ArchiveError(result.stderr.strip() or result.stdout.strip() or f"无法解压 {source.name}")


def extract_archive(source: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    lower = source.name.lower()
    try:
        if lower.endswith(".zip"):
            _extract_zip(source, destination)
        elif lower.endswith((".tar", ".tar.gz", ".tgz", ".gz")):
            _extract_tar(source, destination)
        elif lower.endswith((".rar", ".7z")):
            _extract_external(source, destination)
        else:
            raise ArchiveError(f"暂不支持该文件格式: {source.name}")
    except (tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        raise ArchiveError(f"压缩包损坏或格式不符 {source.name}: {exc}") from exc
    finally:
        _prepare_extracted_tree(destination)


def _extract_nested(root: Path, max_depth: int = 6) -> List[str]:
    scanned = set()
    frontier = [root]
    nested_root = root / "__bmc_nested__"
    counter = 0
    warnings = []
    for _ in range(max_depth):
        archives = []
        for base in frontier:
            for candidate in base.rglob("*"):
                if candidate.is_file() and is_archive(candidate) and candidate not in scanned:
                    archives.append(candidate)
                    scanned.add(candidate)
        if not archives:
            break
        frontier = []
        for source in archives:
            counter += 1
            destination = nested_root / f"{counter:03d}_{source.name.replace('.', '_')}"
            try:
                extract_archive(source, destination)
            except (ArchiveError, OSError) as exc:
                warnings.append(f"嵌套压缩包 {source.name} 未解压：{exc}")
                continue
            frontier.append(destination)
    if frontier and any(is_archive(p) for base in frontier for p in base.rglob('*') if p.is_file()):
        warnings.append(f"达到嵌套解压深度上限 {max_depth}，请单独选择内层日志包")
    return warnings


@contextlib.contextmanager
def materialize_input(source: Path) -> Iterator[Tuple[List[Path], List[str]]]:
    source = source.expanduser().resolve()
    if not source.exists():
        raise FileNotFoundError(f"输入不存在: {source}")
    if source.is_dir():
        archives = sorted(
            (candidate for candidate in source.rglob("*") if candidate.is_file() and is_archive(candidate)),
            key=lambda item: str(item).lower(),
        )
        if not archives:
            yield [source], []
            return
        with tempfile.TemporaryDirectory(prefix="dp2220-bmc-batch-") as temp:
            staging = Path(temp)
            warnings = []
            for index, archive in enumerate(archives, start=1):
                destination = staging / f"{index:04d}_{archive.name.replace('.', '_')}"
                try:
                    extract_archive(archive, destination)
                    warnings.extend(_extract_nested(destination))
                except (ArchiveError, OSError) as exc:
                    warnings.append(f"跳过 {archive.name}: {exc}")
            # Search both the original directory (already unpacked bundles) and
            # the temporary staging area (archives found anywhere below it).
            yield [source, staging], warnings
        return
    if not is_archive(source):
        raise ArchiveError("请选择 BMC 日志目录，或 tar/tar.gz/tgz/zip/rar/7z 压缩包。")
    with tempfile.TemporaryDirectory(prefix="dp2220-bmc-") as temp:
        root = Path(temp)
        extract_archive(source, root)
        warnings = _extract_nested(root)
        yield [root], warnings


def discover_bundles(root: Path) -> List[Path]:
    bundles = set()
    for system_info in root.rglob("system_info.txt"):
        if system_info.parent.name == "Components":
            candidate = system_info.parent.parent
            if (candidate / "Runtime" / "ipmi_dump").is_dir() or (candidate / "Logs").is_dir():
                bundles.add(candidate)
    return sorted(bundles, key=lambda item: str(item).lower())
