# PEM → JKS 便携包实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让工具兼容 Java 8、在界面内检查 Java 8 与 Python 3 环境、并打包成内置 Python 依赖的客户交付便携包。

**Architecture:** 5 个任务：① jks_builder 改用 legacy PBESv1 兼容 Java 8；② 新增 env_check 模块；③ GUI 显示环境检查并拦截生成；④ 构建脚本产出 dist/pem2jks-portable.zip；⑤ 便携包在 Java 8/17 双环境端到端验证。设计见 `docs/superpowers/specs/2026-12-28-pem2jks-portable-design.md`。

**Tech Stack:** Python 3.11 + PySide6 6.12.1 + cryptography 48.0.0 + keytool（Java 8 / Java 17）

## Global Constraints

- 工作目录：`D:\202611\pem2jks`（git 仓库，main 分支；新开分支 `feature/portable` 并在其上提交）
- 本机环境特殊：bash 里可能没有 `python`/`git` 在 PATH 中。不可用时用完整路径：
  - Python：`/c/Users/Lenovo/AppData/Local/Programs/Python/Python311/python.exe`
  - git：`/d/Git/cmd/git.exe`
- Java 8 路径：`C:\Program Files\ojdkbuild\java-1.8.0-openjdk-1.8.0.332-1\bin`（keytool.exe 在其下）；默认 PATH 上是 Java 17（`D:\jdk-17\bin`）
- 面向用户的文案全中文；代码注释中文
- 测试命令 `python -m pytest tests -v`（无 `python` 时用上面的完整路径）
- 打包依赖版本固定：PySide6-Essentials==6.12.1、shiboken6==6.12.1、cryptography==48.0.0、cffi==2.0.0、pycparser==3.0；Python embeddable 为 3.11.5
- 构建产物（`build/`、`dist/`、`packaging/cache/`、`.superpowers/`）不入库

## File Structure

```
pem2jks/
├── src/
│   ├── jks_builder.py        # 修改：legacy PBESv1（Task 1）
│   ├── env_check.py          # 新增：环境检查（Task 2）
│   ├── main.py               # 修改：环境栏 + 生成门禁（Task 3）
│   └── styles.py             # 修改：#envLabel 样式（Task 3）
├── tests/
│   ├── test_jks_builder.py   # 追加 Java 8 兼容测试（Task 1）
│   ├── test_env_check.py     # 新增（Task 2）
│   └── test_gui_flow.py      # 追加环境检查 GUI 测试（Task 3）
├── packaging/
│   ├── build_portable.py     # 新增：构建脚本（Task 4）
│   ├── README.txt            # 新增：客户使用说明（Task 4）
│   └── verify_portable.py    # 新增：便携包验证脚本（Task 5）
└── .gitignore / README.md    # 修改：忽略构建产物、打包章节（Task 4）
```

---

### Task 1: Java 8 兼容（legacy PBESv1）

**Files:**
- Modify: `src/jks_builder.py`
- Test: `tests/test_jks_builder.py`（追加）

**Interfaces:**
- Consumes: 现有 `build_jks(...)`、`_run_keytool(args)`（模块级函数，测试 monkeypatch 它）
- Produces: 同签名 `build_jks`，内部 PKCS12 加密改用 legacy PBESv1

- [ ] **Step 1: 先创建分支**

```bash
git checkout -b feature/portable
```

- [ ] **Step 2: 追加失败测试到 tests/test_jks_builder.py 末尾**

```python
# ---- Java 8 兼容（legacy PBESv1） ----
import os

JAVA8_KEYTOOL = r"C:\Program Files\ojdkbuild\java-1.8.0-openjdk-1.8.0.332-1\bin\keytool.exe"


def _run_with(keytool):
    """替换 _run_keytool，强制用指定 keytool 执行。"""
    def runner(args):
        return subprocess.run([keytool, *args], capture_output=True, timeout=60)
    return runner


@pytest.mark.skipif(not os.path.exists(JAVA8_KEYTOOL), reason="本机未安装 Java 8 keytool")
def test_build_jks_java8_keytool_compatible(chain_pems, tmp_path, monkeypatch):
    """Java 8 的 keytool 必须能读取我们生成的 PKCS12 并转换为 JKS。"""
    monkeypatch.setattr("src.jks_builder._run_keytool", _run_with(JAVA8_KEYTOOL))
    out = tmp_path / "out_java8.jks"
    build_jks(chain_pems["leaf_pem"], chain_pems["leaf_key_pem"], chain_pems["ca_pem"],
              "java8alias", "storepass123", "keypass456", str(out))
    assert out.exists() and out.stat().st_size > 0
    r = subprocess.run([JAVA8_KEYTOOL, "-list", "-keystore", str(out),
                        "-storepass", "storepass123"], capture_output=True, timeout=60)
    assert r.returncode == 0
```

- [ ] **Step 3: 运行测试确认失败**

Run: `python -m pytest tests/test_jks_builder.py::test_build_jks_java8_keytool_compatible -v`
Expected: FAIL（Java 8 keytool 报无法读取 PKCS12 → `JksBuildError`）

- [ ] **Step 4: 修改 src/jks_builder.py**

把导入行改为：

```python
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import PrivateFormat, pkcs12
```

在 `JksBuildError` 定义之后新增：

```python
def _legacy_p12_encryption(password: bytes):
    """legacy PBESv1（3DES + HMAC-SHA1）：Java 8 与 Java 17 的 keytool 都能读取。"""
    return (PrivateFormat.PKCS12.encryption_builder()
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(password))
```

把 `build_jks` 中的 `serialize_key_and_certificates` 调用里的
`encryption_algorithm=serialization.BestAvailableEncryption(storepass.encode("utf-8")),`
改为
`encryption_algorithm=_legacy_p12_encryption(storepass.encode("utf-8")),`

- [ ] **Step 5: 运行测试确认通过**

Run: `python -m pytest tests/test_jks_builder.py -v`
Expected: 5 个测试全部 PASS（4 原有 + 1 新增）

- [ ] **Step 6: Commit**

```bash
git add src/jks_builder.py tests/test_jks_builder.py
git commit -m "fix: PKCS12 改用 legacy PBESv1，兼容 Java 8 keytool"
```

---

### Task 2: 环境检查模块 src/env_check.py

**Files:**
- Create: `src/env_check.py`
- Test: `tests/test_env_check.py`

**Interfaces:**
- Consumes: 无
- Produces:
  - `EnvInfo` dataclass：`java_ok: bool, java_version: str, keytool_path: str, python_ok: bool, python_version: str, errors: list[str]`
  - `parse_java_version(text: str) -> str`
  - `java_major(version: str) -> int`
  - `check_environment() -> EnvInfo`
  - 模块级常量 `MIN_PYTHON = (3, 9)`（测试会 monkeypatch 它）

- [ ] **Step 1: 写失败测试 tests/test_env_check.py**

```python
"""env_check 环境检查模块测试。"""
import subprocess

from src import env_check
from src.env_check import check_environment, java_major, parse_java_version


def _fake_proc(out: bytes):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=out, stderr=b"")


def test_parse_java_version_java8():
    assert parse_java_version('openjdk version "1.8.0_332"\nOpenJDK Runtime') == "1.8.0_332"


def test_parse_java_version_java17():
    assert parse_java_version('openjdk version "17.0.20" 2026-07-21') == "17.0.20"


def test_parse_java_version_garbage():
    assert parse_java_version("no version here") == ""


def test_java_major():
    assert java_major("1.8.0_332") == 8
    assert java_major("17.0.20") == 17
    assert java_major("11.0.15+10") == 11
    assert java_major("") == 0
    assert java_major("garbage") == 0


def test_check_environment_java8_ok(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: r"C:\jdk8\bin\keytool.exe")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'openjdk version "1.8.0_332"\n'))
    info = check_environment()
    assert info.java_ok and info.python_ok
    assert info.java_version == "1.8.0_332"
    assert info.keytool_path == r"C:\jdk8\bin\keytool.exe"
    assert info.errors == []


def test_check_environment_java_too_old(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: "keytool")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'java version "1.7.0_80"\n'))
    info = check_environment()
    assert not info.java_ok
    assert any("Java 8" in e for e in info.errors)


def test_check_environment_keytool_missing(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: None)
    info = check_environment()
    assert not info.java_ok
    assert any("未找到 keytool" in e for e in info.errors)


def test_check_environment_python_too_old(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: "keytool")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'openjdk version "17.0.20"\n'))
    monkeypatch.setattr(env_check, "MIN_PYTHON", (99, 0))
    info = check_environment()
    assert not info.python_ok
    assert any("Python" in e for e in info.errors)
```

- [ ] **Step 2: 运行测试确认失败**

Run: `python -m pytest tests/test_env_check.py -v`
Expected: FAIL，`ModuleNotFoundError: No module named 'src.env_check'`

- [ ] **Step 3: 实现 src/env_check.py**

```python
"""运行环境检查：Java (keytool) >= 8 与 Python >= 3.9。"""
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
                [kt, "-J-version"], capture_output=True, timeout=KEYTOOL_TIMEOUT)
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
```

- [ ] **Step 4: 运行测试确认通过**

Run: `python -m pytest tests/test_env_check.py -v`
Expected: 8 个测试全部 PASS

- [ ] **Step 5: Commit**

```bash
git add src/env_check.py tests/test_env_check.py
git commit -m "feat: 新增运行环境检查（Java>=8 / Python>=3.9）"
```

---

### Task 3: GUI 集成环境检查

**Files:**
- Modify: `src/main.py`、`src/styles.py`
- Test: `tests/test_gui_flow.py`（追加）

**Interfaces:**
- Consumes: `src.env_check.check_environment() -> EnvInfo`（Task 2）
- Produces: `MainWindow.env_label`（常驻环境栏 QLabel）、`MainWindow._env_ok: bool`；`_validate` 的 ready 条件 AND `_env_ok`

- [ ] **Step 1: 追加失败测试到 tests/test_gui_flow.py 末尾**

```python
# ---- 环境检查 GUI 集成 ----
from src.env_check import EnvInfo


def test_env_ok_displayed(qapp, style, monkeypatch):
    monkeypatch.setattr("src.main.check_environment", lambda: EnvInfo(
        java_ok=True, java_version="1.8.0_332", keytool_path="keytool",
        python_ok=True, python_version="3.11.5"))
    w = MainWindow()
    assert "环境检查" in w.env_label.text()
    assert "Java 1.8.0_332" in w.env_label.text()
    assert "✓" in w.env_label.text()
    assert w._env_ok


def test_env_failure_blocks_generate(qapp, style, chain_pems, monkeypatch, tmp_path):
    monkeypatch.setattr("src.main.check_environment", lambda: EnvInfo(
        java_ok=False, java_version="", keytool_path="",
        python_ok=True, python_version="3.11.5",
        errors=["未找到 keytool：请安装 Java 8 及以上版本并加入 PATH"]))
    w = MainWindow()
    assert "未找到 keytool" in w.env_label.text()
    assert not w._env_ok
    cert = tmp_path / "cert.pem"
    cert.write_bytes(chain_pems["leaf_pem"])
    key = tmp_path / "key.pem"
    key.write_bytes(chain_pems["leaf_key_pem"])
    w.row_cert.edit.setText(str(cert))
    w.row_key.edit.setText(str(key))
    w.store_pass.setText("storepass1")
    w.store_pass2.setText("storepass1")
    assert not w.btn_generate.isEnabled()
```

- [ ] **Step 2: 运行测试确认失败**

Run: `python -m pytest tests/test_gui_flow.py -v -k env`
Expected: FAIL（`AttributeError: 'MainWindow' object has no attribute 'env_label'`）

- [ ] **Step 3: 修改 src/styles.py，在 QSS 末尾（闭合三引号之前）追加**

```css
#envLabel { font-size: 12px; }
```

- [ ] **Step 4: 修改 src/main.py**

a) 顶部 import 区（`from src.jks_builder import ...` 附近）加一行：

```python
from src.env_check import check_environment
```

b) `MainWindow.__init__` 在 `self._build_ui()` 之后追加：

```python
        self._env = check_environment()
        self._env_ok = self._env.java_ok and self._env.python_ok
        self._show_env()
```

c) `_build_ui` 中，在 `self.status_box = QVBoxLayout()` 之前插入环境栏（常驻，不走 `_status_labels`，`_validate` 不会清它）：

```python
        self.env_label = QLabel()
        self.env_label.setObjectName("envLabel")
        self.env_label.setWordWrap(True)
        form.addWidget(self.env_label)

        self.status_box = QVBoxLayout()
        form.addLayout(self.status_box)
```

d) 新增方法（放在 `_password_row` 之后）：

```python
    def _show_env(self):
        """常驻显示环境检查结果：满足绿字，不满足红字。"""
        e = self._env
        if self._env_ok:
            self.env_label.setText(
                f"环境检查：Java {e.java_version} ✓ · Python {e.python_version} ✓")
            self.env_label.setStyleSheet(f"color: {COLOR_OK}; font-size: 12px;")
        else:
            self.env_label.setText("环境检查：" + "；".join(e.errors))
            self.env_label.setStyleSheet(f"color: {COLOR_ERR}; font-size: 12px;")
```

e) `_validate` 末尾的 ready 条件，在 `and (not self._keyfile_locked or bool(self.keyfile_pass.text())))` 之前加一行 `and self._env_ok`，即：

```python
        ready = bool(cert_pem and key_pem and not errors
                     and bool(storepass) and storepass == self.store_pass2.text()
                     and (not keypass or keypass == self.key_pass2.text())
                     and (not self._keyfile_locked or bool(self.keyfile_pass.text()))
                     and self._env_ok)
```

- [ ] **Step 5: 运行测试确认通过**

Run: `python -m pytest tests -v`
Expected: 全部 PASS（原 22 + 本任务 2 个 + Task 2 的 8 个 + Task 1 的 1 个）

- [ ] **Step 6: Commit**

```bash
git add src/main.py src/styles.py tests/test_gui_flow.py
git commit -m "feat: 界面显示环境检查结果，环境不满足时禁用生成"
```

---

### Task 4: 便携包构建脚本与客户说明

**Files:**
- Create: `packaging/build_portable.py`, `packaging/README.txt`
- Modify: `.gitignore`, `README.md`

**Interfaces:**
- Consumes: 项目 `src/*.py`（Task 1-3 完成后）
- Produces: `dist/pem2jks-portable.zip`（顶层目录 `pem2jks-portable/`）

- [ ] **Step 1: 创建 packaging/README.txt（客户中文使用说明，UTF-8）**

```
PEM → JKS 证书转换工具（便携版）使用说明
========================================

一、运行前提
1. 本机已安装 Java 8 或更高版本（需要 keytool 命令，随 JDK/JRE 安装），
   并确保 Java 的 bin 目录已加入系统 PATH 环境变量。
2. 无需安装 Python：本工具已内置 Python 3.11 运行环境与全部依赖库。

二、启动
将整个文件夹解压到本地（请勿只拷贝 run.bat），双击 run.bat 启动图形界面。
启动后界面状态区第一行会显示环境检查结果：
  - 绿色「环境检查：Java 1.x ✓ · Python 3.x ✓」表示环境满足要求；
  - 红色提示表示 Java 未安装或版本过低，请按提示安装 Java 8 及以上版本后再试。
  - 环境不满足时「校验并生成 JKS」按钮不可用。

三、使用步骤
1. 选择「证书文件」(.pem/.crt/.cer) 与「私钥文件」(.pem/.key)；
   证书文件内如已包含中间证书/根证书会自动识别并参与链校验；
2. 如有额外的 CA 链文件，在「CA 链（可选）」中选择；
3. 查看状态区：证书与私钥是否匹配、证书链是否完整（断链红字阻止生成，缺根黄字提示）；
4. 填写 Keystore 密码；私钥密码可自定义，留空则与 Keystore 密码一致；
5. 输出路径可留空（默认生成在证书同目录、以证书 CN 命名）；
6. 点击「校验并生成 JKS」，成功后点「打开所在文件夹」查看输出。
```

- [ ] **Step 2: 创建 packaging/build_portable.py**

```python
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

PY_VERSION = "3.11.5"
EMBED_URL = (f"https://www.python.org/ftp/python/{PY_VERSION}/"
             f"python-{PY_VERSION}-embed-amd64.zip")
EMBED_ZIP = os.path.join(CACHE, f"python-{PY_VERSION}-embed-amd64.zip")
WHEEL_DIR = os.path.join(CACHE, "wheels")
PACKAGES = [
    "PySide6-Essentials==6.12.1",
    "shiboken6==6.12.1",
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
        prefix = pkg.split("==")[0].lower().replace("-", "_")
        if any(f.startswith(prefix + "-") for f in existing):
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
    for fn in os.listdir(WHEEL_DIR):
        if fn.endswith(".whl"):
            with zipfile.ZipFile(os.path.join(WHEEL_DIR, fn)) as z:
                z.extractall(dst)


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

    # 2. _pth：让内置 Python 能导入依赖库（Lib\site-packages）与应用根目录（..）
    pth = os.path.join(py_dir, "python311._pth")
    with open(pth, "w", encoding="utf-8") as f:
        f.write("python311.zip\n.\n..\nLib\\site-packages\n")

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
```

- [ ] **Step 3: 更新 .gitignore，追加四行**

```
.superpowers/
build/
dist/
packaging/cache/
```

- [ ] **Step 4: 更新 README.md，末尾追加章节**

````markdown
## 打包给客户（便携版）

```bash
python packaging/build_portable.py   # 生成 dist/pem2jks-portable.zip
python packaging/verify_portable.py  # 验证（Java 8 与默认 Java 各跑一遍）
```

便携包内置 Python 3.11 与全部依赖库，客户机只需 Java 8 及以上（keytool）。
````

- [ ] **Step 5: 运行构建脚本（首次会联网下载 embeddable ~11MB 与 5 个 wheel）**

Run: `python packaging/build_portable.py`
Expected: 输出 `完成：D:\202611\pem2jks\dist\pem2jks-portable.zip（xx.x MB）`

- [ ] **Step 6: 检查 zip 顶层结构**

Run: `python -c "import zipfile; z=zipfile.ZipFile('dist/pem2jks-portable.zip'); n=z.namelist(); print(len(n)); print([x for x in n if x.count('/')<=1 and not x.endswith('/')][:15]); print(any('PySide6/QtWidgets.pyd' in x for x in n), any('cryptography' in x for x in n))"`
Expected: 含 `pem2jks-portable/run.bat`、`pem2jks-portable/README.txt`、`pem2jks-portable/python/pythonw.exe`、`pem2jks-portable/src/main.py`；两个 True（PySide6 与 cryptography 库已入包）

- [ ] **Step 7: Commit（build/dist/cache 已被忽略，不入库）**

```bash
git add packaging/build_portable.py packaging/README.txt .gitignore README.md
git commit -m "feat: 便携包构建脚本与客户使用说明"
```

---

### Task 5: 便携包端到端验证（Java 8 + 默认 Java 双环境）

**Files:**
- Create: `packaging/verify_portable.py`

**Interfaces:**
- Consumes: `dist/pem2jks-portable.zip`（Task 4 产物）、`tests/conftest.py` 的 `_make_cert/_cert_pem/_key_pem`、便携包内 GUI 的 `MainWindow.env_label` / `_env_ok`（Task 3）
- Produces: `python packaging/verify_portable.py` 退出码 0=全部通过

- [ ] **Step 1: 创建 packaging/verify_portable.py**

```python
"""验证 dist/pem2jks-portable.zip：解压到临时目录，用内置 Python 驱动 GUI 全流程。

用法：python packaging/verify_portable.py
分别在「Java 8 优先的 PATH」与「默认 PATH（Java 17）」下各跑一次。
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from conftest import _cert_pem, _key_pem, _make_cert  # noqa: E402

ZIP_PATH = os.path.join(ROOT, "dist", "pem2jks-portable.zip")
PKG_NAME = "pem2jks-portable"
JAVA8_BIN = r"C:\Program Files\ojdkbuild\java-1.8.0-openjdk-1.8.0.332-1\bin"
JAVA8_KEYTOOL = os.path.join(JAVA8_BIN, "keytool.exe")

DRIVER = r'''
import json, os, sys
from PySide6.QtWidgets import QApplication
from src.main import MainWindow
from src.styles import QSS
app = QApplication([])
app.setStyleSheet(QSS)
w = MainWindow()
cert, key, out = sys.argv[1], sys.argv[2], sys.argv[3]
w.row_cert.edit.setText(cert)
w.row_key.edit.setText(key)
w.row_out.edit.setText(out)
w.store_pass.setText("storepass1")
w.store_pass2.setText("storepass1")
res = {"env_text": w.env_label.text(), "env_ok": w._env_ok,
       "enabled": w.btn_generate.isEnabled()}
w._generate()
res["status"] = [l.text() for l in w._status_labels]
res["jks"] = os.path.exists(out)
print("RESULT:" + json.dumps(res, ensure_ascii=True))
'''


def _run_flow(work, prepend_path, keytool_check, label):
    """用便携包内置 Python 跑一次 GUI 全流程，再用指定 keytool 复核产物。"""
    cert = os.path.join(work, "cert.pem")
    key = os.path.join(work, "key.pem")
    out = os.path.join(work, f"out_{label}.jks")
    env = dict(os.environ)
    if prepend_path:
        env["PATH"] = prepend_path + os.pathsep + env.get("PATH", "")
    env["QT_QPA_PLATFORM"] = "offscreen"
    py = os.path.join(work, "python", "python.exe")
    proc = subprocess.run([py, "-c", DRIVER, cert, key, out], cwd=work, env=env,
                          capture_output=True, timeout=300)
    text = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    line = next((l for l in text.splitlines() if l.startswith("RESULT:")), None)
    if not line:
        print(f"[{label}] 驱动脚本失败:\n{text}")
        return False
    res = json.loads(line[len("RESULT:"):])
    print(f"[{label}] 环境栏: {res['env_text']}")
    print(f"[{label}] 按钮可用={res['enabled']} JKS存在={res['jks']}")
    ok = bool(res["env_ok"] and res["jks"])
    r = subprocess.run([keytool_check, "-list", "-keystore", out,
                        "-storepass", "storepass1"],
                       capture_output=True, timeout=60)
    print(f"[{label}] keytool 复核 rc={r.returncode}")
    return ok and r.returncode == 0


def main() -> int:
    if not os.path.exists(ZIP_PATH):
        print("未找到", ZIP_PATH, "请先运行 python packaging/build_portable.py")
        return 1
    work = tempfile.mkdtemp(prefix="pem2jks_verify_")
    try:
        with zipfile.ZipFile(ZIP_PATH) as z:
            z.extractall(work)
        pkg = os.path.join(work, PKG_NAME)
        root_cert, root_key = _make_cert("Verify Root CA")
        int_cert, int_key = _make_cert("Verify Int CA", root_cert, root_key)
        leaf_cert, leaf_key = _make_cert("verify.example.com", int_cert, int_key,
                                         ca=False)
        with open(os.path.join(pkg, "cert.pem"), "wb") as f:
            f.write(_cert_pem(leaf_cert))
        with open(os.path.join(pkg, "key.pem"), "wb") as f:
            f.write(_key_pem(leaf_key))
        ok = True
        if os.path.exists(JAVA8_KEYTOOL):
            ok = _run_flow(pkg, JAVA8_BIN, JAVA8_KEYTOOL, "java8") and ok
        else:
            print("本机未找到 Java 8，跳过 java8 场景")
        ok = _run_flow(pkg, "", "keytool", "default") and ok
        print("验证结果:", "全部通过" if ok else "存在失败")
        return 0 if ok else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 2: 运行验证**

Run: `python packaging/verify_portable.py`
Expected: 输出
- `[java8] 环境栏: 环境检查：Java 1.8.0_332 ✓ · Python 3.11.5 ✓`
- `[java8] 按钮可用=True JKS存在=True`、`[java8] keytool 复核 rc=0`
- `[default] 环境栏: 环境检查：Java 17.0.20 ✓ · Python 3.11.5 ✓`（版本号以本机 PATH 上 Java 为准）
- `[default] keytool 复核 rc=0`
- `验证结果: 全部通过`

- [ ] **Step 3: 全量回归**

Run: `python -m pytest tests -v`
Expected: 全部 PASS（31 个：原 22 + Task 1 的 1 + Task 2 的 8）

- [ ] **Step 4: Commit**

```bash
git add packaging/verify_portable.py
git commit -m "test: 便携包端到端验证脚本（Java 8 与默认 Java 双环境）"
```

---

## Self-Review 结果

- **Spec coverage**：Java 8 兼容（Task 1）、env_check（Task 2）、GUI 环境栏+门禁（Task 3）、便携包结构与构建（Task 4）、Java 8/17 验证（Task 5）——设计全部覆盖
- **Placeholder scan**：无 TBD/TODO，所有步骤含完整代码
- **Type consistency**：`EnvInfo` 字段、`check_environment()`、`_legacy_p12_encryption(password)`、`MainWindow.env_label/_env_ok` 在各任务中签名一致
