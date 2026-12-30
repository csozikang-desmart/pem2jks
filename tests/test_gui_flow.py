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
def _pump_until_fetch_done(w, timeout_ms=15000):
    """驱动真实 Tk 主循环等待后台下载完成（after(0, ...) 需主循环才能执行）。"""
    def _poll():
        if not w._fetch_in_progress:
            w.quit()
        else:
            w.after(50, _poll)

    w.after(50, _poll)
    timeout_id = w.after(timeout_ms, w.quit)
    try:
        w.mainloop()
    finally:
        w.after_cancel(timeout_id)


def _span(btn):
    return int(str(btn.grid_info()["columnspan"]))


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
        assert _span(w.btn_fetch) == 2  # 仅下载按钮可见时占右侧两列
        w._fetch_missing()
        _pump_until_fetch_done(w)
        assert not w._fetch_in_progress
        texts = [l.text() for l in w._status_labels]
        assert any("证书链完整" in t for t in texts), texts
        assert any("已自动下载" in t for t in texts), texts
        assert w.btn_fetch.winfo_manager() == ""
        assert w.btn_generate.isEnabled()
        assert _span(w.btn_generate) == 3  # 只剩生成按钮 → 占满整行
    finally:
        w.destroy()


def test_late_fetch_result_discarded_after_input_switch(monkeypatch, tmp_path):
    """下载期间切换证书文件：旧上下文的迟到结果被丢弃，不污染新的证书池/状态区。"""
    import threading
    from test_chain_fetch import _aia_cert
    from src.chain_fetch import FetchResult

    root_cert, root_key = _aia_cert("Root CA")
    int_cert, int_key = _aia_cert("Inter CA", root_cert, root_key)
    leaf_cert, leaf_key = _aia_cert("old.example.com", int_cert, int_key,
                                    ca=False, aia_url="http://a/root.crt")
    cert_old = tmp_path / "old.pem"
    cert_old.write_bytes(_cert_pem(leaf_cert) + _cert_pem(int_cert))
    key_old = tmp_path / "old_key.pem"
    key_old.write_bytes(_key_pem(leaf_key))

    # 切换后的新输入：证书文件内自带完整链（叶子+中间+根）
    root2, root2_key = _aia_cert("New Root CA")
    int2, int2_key = _aia_cert("New Inter CA", root2, root2_key)
    leaf2, leaf2_key = _aia_cert("new.example.com", int2, int2_key, ca=False)
    cert_new = tmp_path / "new.pem"
    cert_new.write_bytes(_cert_pem(leaf2) + _cert_pem(int2) + _cert_pem(root2))
    key_new = tmp_path / "new_key.pem"
    key_new.write_bytes(_key_pem(leaf2_key))

    started = threading.Event()
    release = threading.Event()

    def slow_complete(leaf, pool, **kw):
        started.set()
        release.wait(10)
        return FetchResult(added=[root_cert], messages=["已自动下载：Root CA（来源 http://a/root.crt）"])

    monkeypatch.setattr("src.main.complete_chain", slow_complete)
    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert_old)
        _set_path(w.row_key.edit, key_old)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")
        assert w.btn_fetch.winfo_manager() == "grid"
        w._fetch_missing()
        assert started.wait(10)  # 后台线程已进入下载
        assert w._fetch_in_progress
        # 下载进行中：切换证书与私钥（触发 _validate 清空 _fetched_cas）
        _set_path(w.row_cert.edit, cert_new)
        _set_path(w.row_key.edit, key_new)
        assert w.btn_fetch.winfo_manager() == "grid"  # 下载中按钮保持可见
        release.set()
        _pump_until_fetch_done(w)
        assert not w._fetch_in_progress
        assert w._fetched_cas == []  # 旧结果未并入
        texts = [l.text() for l in w._status_labels]
        assert not any("已自动下载" in t for t in texts), texts
        assert any("证书链完整" in t for t in texts), texts  # 新输入自身链完整
        assert w.btn_fetch.winfo_manager() == ""  # 按钮恢复按当前输入显隐
        assert w.btn_generate.isEnabled()  # 新输入可用性不受影响
    finally:
        release.set()
        w.destroy()


def test_leaf_only_without_ca_keeps_generate_enabled_and_offers_fetch(tmp_path):
    """只选叶子证书（CA 链留空）：不阻断生成，黄字提示可选 CA 链并显示自动下载按钮。"""
    from test_chain_fetch import _aia_cert

    root_cert, root_key = _aia_cert("Root CA")
    int_cert, int_key = _aia_cert("Inter CA", root_cert, root_key)
    leaf_cert, leaf_key = _aia_cert("leafonly.example.com", int_cert, int_key,
                                    ca=False, aia_url="http://a/inter.crt")
    cert = tmp_path / "cert.pem"
    cert.write_bytes(_cert_pem(leaf_cert))
    key = tmp_path / "key.pem"
    key.write_bytes(_key_pem(leaf_key))

    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert)
        _set_path(w.row_key.edit, key)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")
        texts = [l.text() for l in w._status_labels]
        assert w.btn_generate.isEnabled()
        assert w.btn_fetch.winfo_manager() == "grid"
        assert any("未提供 CA 链" in t for t in texts), texts
        assert not any("不配套" in t for t in texts), texts
    finally:
        w.destroy()


def test_self_signed_leaf_only_reports_complete(tmp_path):
    """只选自签名证书（无 CA 链）：提示链完整（自签名证书），不显示自动下载按钮。"""
    from test_chain_fetch import _aia_cert

    root_cert, root_key = _aia_cert("Self Root CA")
    cert = tmp_path / "self.pem"
    cert.write_bytes(_cert_pem(root_cert))
    key = tmp_path / "self_key.pem"
    key.write_bytes(_key_pem(root_key))

    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert)
        _set_path(w.row_key.edit, key)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")
        texts = [l.text() for l in w._status_labels]
        assert any("证书链完整（自签名证书）" in t for t in texts), texts
        assert w.btn_fetch.winfo_manager() == ""
        assert w.btn_generate.isEnabled()
    finally:
        w.destroy()
