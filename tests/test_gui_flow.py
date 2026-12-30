"""GUI 层流程测试：Tkinter 界面驱动（证书链校验、生成、环境检查）。"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))

from conftest import _cert_pem, _key_pem, _make_cert

from src.env_check import EnvInfo
from src.main import MainWindow


def _new_window():
    w = MainWindow()
    w.withdraw()
    return w


def _set_path(row_edit, path):
    row_edit.setText(str(path))


def test_fullchain_in_cert_file_validates_and_generates(tmp_path):
    """证书 PEM 内含 叶子+中间+根：解析 CA、链路完整、生成 JKS 证书链长 3。"""
    root_cert, root_key = _make_cert("GUI Root CA")
    int_cert, int_key = _make_cert("GUI Intermediate CA", root_cert, root_key)
    leaf_cert, leaf_key = _make_cert("gui.example.com", int_cert, int_key, ca=False)

    cert = tmp_path / "cert.pem"
    cert.write_bytes(_cert_pem(leaf_cert) + _cert_pem(int_cert) + _cert_pem(root_cert))
    key = tmp_path / "key.pem"
    key.write_bytes(_key_pem(leaf_key))
    out = tmp_path / "out.jks"

    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert)
        _set_path(w.row_key.edit, key)
        _set_path(w.row_out.edit, out)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")

        texts = [l.text() for l in w._status_labels]
        assert any("CA 证书，已解析" in t for t in texts)
        assert any("证书链完整" in t for t in texts)
        assert w.btn_generate.isEnabled()

        w._generate()
        assert out.exists()
    finally:
        w.destroy()

    listing = subprocess.run(
        ["keytool", "-list", "-v", "-keystore", str(out), "-storepass", "storepass1"],
        capture_output=True, timeout=60)
    text = (listing.stdout.decode("gbk", errors="replace")
            + listing.stdout.decode("utf-8", errors="replace"))
    assert re.search(r"chain length:\s*3|证书链长度:\s*3", text), text[:500]


def test_broken_chain_in_cert_file_blocks(chain_pems, tmp_path):
    """证书 PEM 内含不配套的中间 CA（同 CN 不同密钥）：断链红字、按钮禁用。"""
    cert = tmp_path / "cert.pem"
    cert.write_bytes(chain_pems["leaf_pem"] + chain_pems["other_int_pem"])
    key = tmp_path / "key.pem"
    key.write_bytes(chain_pems["leaf_key_pem"])

    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert)
        _set_path(w.row_key.edit, key)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")

        texts = [l.text() for l in w._status_labels]
        assert any(("断链" in t or "不配套" in t) and "签名校验失败" in t for t in texts), texts
        assert not w.btn_generate.isEnabled()
    finally:
        w.destroy()


# ---- 环境检查 GUI 集成 ----
def test_env_ok_displayed(monkeypatch):
    monkeypatch.setattr("src.main.check_environment", lambda: EnvInfo(
        java_ok=True, java_version="1.8.0_332", keytool_path="keytool",
        python_ok=True, python_version="3.11.5"))
    w = _new_window()
    try:
        assert "环境检查" in w.env_label.text()
        assert "Java 1.8.0_332" in w.env_label.text()
        assert "✓" in w.env_label.text()
        assert w._env_ok
    finally:
        w.destroy()


def test_env_failure_blocks_generate(chain_pems, monkeypatch, tmp_path):
    monkeypatch.setattr("src.main.check_environment", lambda: EnvInfo(
        java_ok=False, java_version="", keytool_path="",
        python_ok=True, python_version="3.11.5",
        errors=["未找到 keytool：请安装 Java 8 及以上版本并加入 PATH"]))
    w = _new_window()
    try:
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
    finally:
        w.destroy()


# ---- AIA 自动补齐 GUI 集成 ----
def test_fetch_button_appears_when_chain_incomplete_and_fetches(monkeypatch, tmp_path):
    """缺根时显示「自动下载缺失证书」按钮；点击后（假下载）链变完整、按钮隐藏。"""
    from test_chain_fetch import _aia_cert
    from src.chain_fetch import FetchResult

    root_cert, root_key = _aia_cert("Root CA")
    int_cert, int_key = _aia_cert("Inter CA", root_cert, root_key)
    leaf_cert, leaf_key = _aia_cert("fetch.example.com", int_cert, int_key,
                                    ca=False, aia_url="http://a/root.crt")
    cert = tmp_path / "cert.pem"
    cert.write_bytes(_cert_pem(leaf_cert) + _cert_pem(int_cert))
    key = tmp_path / "key.pem"
    key.write_bytes(_key_pem(leaf_key))

    def fake_complete(leaf, pool, **kw):
        return FetchResult(added=[root_cert], messages=["已自动下载：Root CA（来源 http://a/root.crt）"])

    monkeypatch.setattr("src.main.complete_chain", fake_complete)
    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert)
        _set_path(w.row_key.edit, key)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")
        assert w.btn_fetch.winfo_manager() == "grid"  # 缺根 → 按钮可见
        w._fetch_missing()

        # 后台线程通过 after(0, ...) 回主线程，需要真实的 Tk 主循环才能执行回调
        def _poll():
            if not w._fetch_in_progress:
                w.quit()
            else:
                w.after(50, _poll)

        w.after(50, _poll)
        timeout_id = w.after(15000, w.quit)  # 安全超时
        w.mainloop()
        w.after_cancel(timeout_id)
        assert not w._fetch_in_progress
        texts = [l.text() for l in w._status_labels]
        assert any("证书链完整" in t for t in texts), texts
        assert any("已自动下载" in t for t in texts), texts
        assert w.btn_fetch.winfo_manager() == ""
        assert w.btn_generate.isEnabled()
    finally:
        w.destroy()
