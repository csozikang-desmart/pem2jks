"""构建客户交付便携包：Python 3.11 embeddable + 依赖库 + src → dist/pem2jks-portable.zip。

用法：python packaging/build_portable.py
"""
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "packaging", "cache")
PKG_NAME = "pem2jks-portable"
BUILD = os.path.join(ROOT, "build", PKG_NAME)
DIST = os.path.join(ROOT, "dist")
ZIP_OUT = os.path.join(DIST, PKG_NAME + ".zip")

# 构建机上的 Java 8 安装目录（可用环境变量 PEM2JKS_JDK8_HOME 覆盖）
JDK8_HOME = os.environ.get(
    "PEM2JKS_JDK8_HOME",
    r"C:\Program Files\ojdkbuild\java-1.8.0-openjdk-1.8.0.332-1")

PY_VERSION = "3.11.5"
EMBED_URL = (f"https://www.python.org/ftp/python/{PY_VERSION}/"
             f"python-{PY_VERSION}-embed-amd64.zip")
EMBED_ZIP = os.path.join(CACHE, f"python-{PY_VERSION}-embed-amd64.zip")
WHEEL_DIR = os.path.join(CACHE, "wheels")
PACKAGES = [
    "cryptography==48.0.0",
    "cffi==2.0.0",
    "pycparser==3.0",
]

RUN_BAT = (
    "@echo off\r\n"
    "cd /d \"%~dp0\"\r\n"
    "start \"\" \"%~dp0python\\pythonw.exe\" -m src.main\r\n"
)


def _download_embed() -> str:
    os.makedirs(CACHE, exist_ok=True)
    if not os.path.exists(EMBED_ZIP):
        print("下载 Python embeddable:", EMBED_URL)
        urllib.request.urlretrieve(EMBED_URL, EMBED_ZIP)
    return EMBED_ZIP


def _download_wheels() -> str:
    os.makedirs(WHEEL_DIR, exist_ok=True)
    existing = [f.lower() for f in os.listdir(WHEEL_DIR) if f.endswith(".whl")]
    for pkg in PACKAGES:
        prefix = pkg.split("==")[0].lower().replace("-", "_") + "-" + pkg.split("==")[1]
        if any(f.startswith(prefix) for f in existing):
            continue
        print("下载 wheel:", pkg)
        subprocess.run(
            [sys.executable, "-m", "pip", "download", "--only-binary", ":all:",
             "--platform", "win_amd64", "--python-version", "311",
             "--implementation", "cp", "--no-deps", "-d", WHEEL_DIR, pkg],
            check=True)
    return WHEEL_DIR


def _extract_wheels(dst: str) -> None:
    os.makedirs(dst, exist_ok=True)
    for pkg in PACKAGES:
        name, ver = pkg.split("==")
        prefix = name.lower().replace("-", "_") + "-" + ver
        matched = [f for f in os.listdir(WHEEL_DIR)
                   if f.lower().startswith(prefix) and f.endswith(".whl")]
        if not matched:
            raise FileNotFoundError(f"缓存中未找到 {pkg} 的 wheel：{WHEEL_DIR}")
        with zipfile.ZipFile(os.path.join(WHEEL_DIR, matched[0])) as z:
            z.extractall(dst)


def _copy_tk(py_dir: str) -> None:
    """从构建机 Python 安装目录拷贝 Tkinter/Tcl/Tk 运行文件到 embeddable。"""
    if sys.version_info[:2] != (3, 11):
        raise SystemExit("需使用 Python 3.11 构建便携包")
    base = sys.base_prefix
    dlls = os.path.join(base, "DLLs")
    for fn in ("_tkinter.pyd", "tcl86t.dll", "tk86t.dll"):
        src = os.path.join(dlls, fn)
        if not os.path.exists(src):
            raise FileNotFoundError(f"未找到 {src}：构建机需为完整 Python 安装（含 Tcl/Tk）")
        shutil.copy2(src, os.path.join(py_dir, fn))
    # 仅拷贝运行时需要的 tcl8.6 与 tk8.6，排除 tix8.4.3/nmake/*.lib 等非运行时文件
    ignore = shutil.ignore_patterns("__pycache__")
    for sub in ("tcl8.6", "tk8.6"):
        shutil.copytree(os.path.join(base, "tcl", sub),
                        os.path.join(py_dir, "tcl", sub), ignore=ignore)
    shutil.copytree(os.path.join(base, "Lib", "tkinter"),
                    os.path.join(py_dir, "Lib", "tkinter"),
                    ignore=shutil.ignore_patterns("__pycache__", "test"))


def _copy_bundled_jre(build_root: str) -> None:
    """拷贝内置 Java 8 最小运行时（keytool 所需），放到 build_root/java/。

    扁平 JRE 布局：java/bin/java.exe + java/bin/server/jvm.dll + java/bin/msvcr100.dll
    + java/lib/rt.jar + java/lib/security/ + java/lib/amd64/jvm.cfg。
    调用方式：java.exe sun.security.tools.keytool.Main <keytool 参数>。
    """
    jre = os.path.join(JDK8_HOME, "jre")
    if not os.path.isdir(jre):
        raise FileNotFoundError(
            f"未找到 Java 8 安装：{JDK8_HOME}（可用环境变量 PEM2JKS_JDK8_HOME 指定）")
    dst = os.path.join(build_root, "java")
    os.makedirs(os.path.join(dst, "bin", "server"))
    os.makedirs(os.path.join(dst, "lib", "amd64"))
    # jvm.dll 依赖 MSVCR100.dll（VC++ 2010 运行库，老系统未必自带），随 java.exe 同目录携带
    for src_rel, dst_rel in (
        (r"bin\java.exe", r"bin\java.exe"),
        (r"bin\msvcr100.dll", r"bin\msvcr100.dll"),
        (r"bin\server\jvm.dll", r"bin\server\jvm.dll"),
        (r"lib\rt.jar", r"lib\rt.jar"),
        (r"lib\amd64\jvm.cfg", r"lib\amd64\jvm.cfg"),
    ):
        src = os.path.join(jre, src_rel)
        if not os.path.exists(src):
            raise FileNotFoundError(f"未找到 {src}")
        shutil.copy2(src, os.path.join(dst, dst_rel))
    shutil.copytree(os.path.join(jre, "lib", "security"),
                    os.path.join(dst, "lib", "security"))
    for fn in ("LICENSE", "ASSEMBLY_EXCEPTION", "THIRD_PARTY_README"):
        p = os.path.join(JDK8_HOME, fn)
        if os.path.exists(p):
            shutil.copy2(p, os.path.join(dst, fn))


def main() -> None:
    if os.path.exists(BUILD):
        shutil.rmtree(BUILD)
    os.makedirs(BUILD)

    embed = _download_embed()
    _download_wheels()

    # 1. Python embeddable
    py_dir = os.path.join(BUILD, "python")
    os.makedirs(py_dir)
    with zipfile.ZipFile(embed) as z:
        z.extractall(py_dir)
    _copy_tk(py_dir)

    # 2. _pth：让内置 Python 能导入依赖库（Lib\site-packages）与应用根目录（..）
    pth = os.path.join(py_dir, "python311._pth")
    with open(pth, "w", encoding="utf-8") as f:
        f.write("python311.zip\n.\n..\nLib\nLib\\site-packages\n")

    # 3. 依赖库
    _extract_wheels(os.path.join(py_dir, "Lib", "site-packages"))

    # 4. 应用代码（只拷贝 .py）
    src_dst = os.path.join(BUILD, "src")
    os.makedirs(src_dst)
    for fn in os.listdir(os.path.join(ROOT, "src")):
        if fn.endswith(".py"):
            shutil.copy2(os.path.join(ROOT, "src", fn), os.path.join(src_dst, fn))

    # 5. 启动脚本与客户说明
    with open(os.path.join(BUILD, "run.bat"), "w", encoding="ascii", newline="") as f:
        f.write(RUN_BAT)
    shutil.copy2(os.path.join(ROOT, "packaging", "README.txt"),
                 os.path.join(BUILD, "README.txt"))
    shutil.copy2(os.path.join(ROOT, "packaging", "THIRD_PARTY_LICENSES.txt"),
                 os.path.join(BUILD, "THIRD_PARTY_LICENSES.txt"))

    # 5.1 内置 Java 8 运行时（keytool 所需），客户机无需安装 Java
    _copy_bundled_jre(BUILD)

    # 6. 打 zip（顶层目录 pem2jks-portable/）
    os.makedirs(DIST, exist_ok=True)
    if os.path.exists(ZIP_OUT):
        os.remove(ZIP_OUT)
    with zipfile.ZipFile(ZIP_OUT, "w", zipfile.ZIP_DEFLATED) as z:
        for root_dir, _dirs, files in os.walk(BUILD):
            for fn in files:
                fp = os.path.join(root_dir, fn)
                arc = os.path.join(PKG_NAME, os.path.relpath(fp, BUILD))
                z.write(fp, arc)
    size = os.path.getsize(ZIP_OUT) / 1024 / 1024
    print(f"完成：{ZIP_OUT}（{size:.1f} MB）")


if __name__ == "__main__":
    main()
