"""运行环境检查：Java (keytool) >= 8 与 Python >= 3.9。"""
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field

MIN_JAVA_MAJOR = 8
MIN_PYTHON = (3, 9)
KEYTOOL_TIMEOUT = 15  # 秒


@dataclass
class EnvInfo:
    java_ok: bool = False
    java_version: str = ""
    keytool_path: str = ""
    python_ok: bool = False
    python_version: str = ""
    errors: list[str] = field(default_factory=list)


def parse_java_version(text: str) -> str:
    """从 `-J-version` 输出提取版本串：openjdk version "1.8.0_332" → 1.8.0_332。"""
    m = re.search(r'version\s+"([^"]+)"', text)
    return m.group(1) if m else ""


def java_major(version: str) -> int:
    """版本串 → 主版本号：1.8.0_332 → 8，17.0.20 → 17；无法解析返回 0。"""
    parts = version.split(".")
    try:
        if parts[0] == "1" and len(parts) > 1:
            return int(parts[1])
        return int(parts[0].split("_")[0].split("-")[0])
    except ValueError:
        return 0


def check_environment() -> EnvInfo:
    """检查 Java（keytool 在 PATH 上且版本 >= 8）与 Python（>= 3.9）。"""
    info = EnvInfo()
    kt = shutil.which("keytool")
    info.keytool_path = kt or ""
    if not kt:
        info.errors.append("未找到 keytool：请安装 Java 8 及以上版本并加入 PATH")
    else:
        try:
            proc = subprocess.run(
                [kt, "-J-version"], capture_output=True, timeout=KEYTOOL_TIMEOUT,
                creationflags=(getattr(subprocess, "CREATE_NO_WINDOW", 0)
                               if os.name == "nt" else 0))
            ver = parse_java_version(
                (proc.stdout + proc.stderr).decode("utf-8", errors="replace"))
            info.java_version = ver
            if java_major(ver) >= MIN_JAVA_MAJOR:
                info.java_ok = True
            else:
                info.errors.append(
                    f"Java 版本不满足要求：当前 {ver or '未知'}，需要 Java 8 及以上")
        except (OSError, subprocess.TimeoutExpired):
            info.errors.append("keytool 无法执行，请检查 Java 安装")
    info.python_version = sys.version.split()[0]
    info.python_ok = sys.version_info[:2] >= MIN_PYTHON
    if not info.python_ok:
        info.errors.append(
            f"Python 版本不满足要求：当前 {info.python_version}，需要 3.9 及以上")
    return info
