"""运行环境检查：Java (keytool) >= 8 与 Python >= 3.9。"""
import glob
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field

MIN_JAVA_MAJOR = 8
MIN_PYTHON = (3, 9)
KEYTOOL_TIMEOUT = 15  # 秒

APP_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 常见 Java 安装目录（PATH 未配置时兜底查找 keytool.exe）
COMMON_KEYTOOL_GLOBS = [
    r"C:\Program Files\Java\*\bin\keytool.exe",
    r"C:\Program Files (x86)\Java\*\bin\keytool.exe",
    r"C:\Program Files\Eclipse Adoptium\*\bin\keytool.exe",
    r"C:\Program Files\OpenJDK\*\bin\keytool.exe",
    r"C:\Program Files\Microsoft\jdk*\bin\keytool.exe",
    r"C:\Program Files\Zulu\*\bin\keytool.exe",
    r"D:\jdk*\bin\keytool.exe",
    r"D:\Java\*\bin\keytool.exe",
]


def _registry_java_homes() -> list[str]:
    """读取 Windows 注册表中登记的 JavaHome 目录（非 Windows 或读取失败返回空）。"""
    homes = []
    try:
        import winreg
    except ImportError:
        return homes
    bases = [
        r"SOFTWARE\JavaSoft\Java Runtime Environment",
        r"SOFTWARE\JavaSoft\Java Development Kit",
        r"SOFTWARE\JavaSoft\JRE",
        r"SOFTWARE\JavaSoft\JDK",
    ]
    for base in bases:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as key:
                i = 0
                while True:
                    try:
                        name = winreg.EnumKey(key, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(key, name) as sub:
                            home, _ = winreg.QueryValueEx(sub, "JavaHome")
                            if home:
                                homes.append(home)
                    except OSError:
                        continue
        except OSError:
            continue
    return homes


def _keytool_candidates() -> list[str]:
    """keytool 候选路径：PATH → java 同目录 → JAVA_HOME → 注册表 → 常见安装目录。"""
    raw = []
    found = shutil.which("keytool")
    if found:
        raw.append(found)
    java = shutil.which("java")
    if java:
        raw.append(os.path.join(os.path.dirname(java), "keytool.exe"))
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        raw.append(os.path.join(java_home, "bin", "keytool.exe"))
    for home in _registry_java_homes():
        raw.append(os.path.join(home, "bin", "keytool.exe"))
    for pattern in COMMON_KEYTOOL_GLOBS:
        raw.extend(sorted(glob.glob(pattern), reverse=True))
    seen, uniq = set(), []
    for path in raw:
        norm = os.path.normcase(os.path.abspath(path))
        if norm not in seen:
            seen.add(norm)
            uniq.append(path)
    return uniq


def find_keytool() -> str | None:
    """查找本机 keytool 可执行文件（PATH、JAVA_HOME、注册表、常见目录），找不到返回 None。"""
    for path in _keytool_candidates():
        if os.path.isfile(path):
            return path
    return None


def find_bundled_java() -> str | None:
    """便携包内置 Java 8 的 java.exe（APP_ROOT/java/bin/java.exe），不存在返回 None。"""
    path = os.path.join(APP_ROOT, "java", "bin", "java.exe")
    return path if os.path.isfile(path) else None


def keytool_command() -> list[str]:
    """执行 keytool 的命令前缀（不含参数）。

    优先内置 Java：java.exe sun.security.tools.keytool.Main ...；
    否则用系统 keytool.exe。
    """
    bundled = find_bundled_java()
    if bundled:
        return [bundled, "sun.security.tools.keytool.Main"]
    kt = find_keytool()
    return [kt] if kt else ["keytool"]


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


def _version_check(cmd: list[str], label: str) -> tuple[bool, str, str]:
    """运行版本命令，返回 (ok, 版本串, 错误消息)。"""
    try:
        proc = _run_version(cmd)
    except (OSError, subprocess.TimeoutExpired):
        return False, "", f"{label}无法执行，请检查 Java 安装或重新解压本工具"
    raw = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").strip()
    ver = parse_java_version(raw)
    if java_major(ver) >= MIN_JAVA_MAJOR:
        return True, ver, ""
    if not ver:
        return False, "", f"{label}启动失败：{raw[:300] or '无输出'}"
    return False, ver, f"Java 版本不满足要求：当前 {ver}，需要 Java 8 及以上"


def check_environment() -> EnvInfo:
    """检查 Java（优先内置 Java 8，其次系统 keytool）>= 8 与 Python >= 3.9。"""
    info = EnvInfo()
    bundled = find_bundled_java()
    if bundled:
        info.keytool_path = bundled
        info.java_ok, info.java_version, err = _version_check(
            [bundled, "-version"], "内置 Java ")
        if err:
            info.errors.append(err)
    else:
        kt = find_keytool()
        info.keytool_path = kt or ""
        if not kt:
            info.errors.append(
                "未找到 keytool：请安装 Java 8 及以上版本并加入 PATH"
                "（已搜索 PATH、JAVA_HOME 与常见安装目录）")
        else:
            info.java_ok, info.java_version, err = _version_check(
                [kt, "-J-version"], "keytool ")
            if err:
                info.errors.append(err)
    info.python_version = sys.version.split()[0]
    info.python_ok = sys.version_info[:2] >= MIN_PYTHON
    if not info.python_ok:
        info.errors.append(
            f"Python 版本不满足要求：当前 {info.python_version}，需要 3.9 及以上")
    return info


def _run_version(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, capture_output=True, timeout=KEYTOOL_TIMEOUT,
        creationflags=(getattr(subprocess, "CREATE_NO_WINDOW", 0)
                       if os.name == "nt" else 0))
