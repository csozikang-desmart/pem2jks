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
    ok = bool(res["env_ok"] and res["jks"] and res["enabled"])
    r = subprocess.run([keytool_check, "-list", "-keystore", out,
                        "-storepass", "storepass1"],
                       capture_output=True, timeout=60)
    print(f"[{label}] keytool 复核 rc={r.returncode}")
    return ok and r.returncode == 0


def main() -> int:
    # Windows 控制台默认 GBK，环境栏含 ✓（U+2713），统一改为 UTF-8 输出
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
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
        java8_ran = os.path.exists(JAVA8_KEYTOOL)
        if java8_ran:
            ok = _run_flow(pkg, JAVA8_BIN, JAVA8_KEYTOOL, "java8") and ok
        else:
            print("本机未找到 Java 8，跳过 java8 场景")
        ok = _run_flow(pkg, "", "keytool", "default") and ok
        if not ok:
            print("验证结果: 存在失败")
        elif java8_ran:
            print("验证结果: 全部通过")
        else:
            print("验证结果: 部分验证（未找到 Java 8，跳过 java8 场景）")
        return 0 if ok else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
