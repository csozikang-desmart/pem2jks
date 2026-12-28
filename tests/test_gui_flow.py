"""GUI 层流程测试：证书文件内嵌 CA 证书的链路校验与生成（offscreen 驱动）。"""
import os
import re
import subprocess
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(__file__))

import pytest

from conftest import _cert_pem, _key_pem, _make_cert

from src.main import MainWindow
from src.styles import QSS


@pytest.fixture(scope="module")
def qapp():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


@pytest.fixture(scope="module")
def style(qapp):
    qapp.setStyleSheet(QSS)


def _set_path(row_edit, path):
    row_edit.setText(str(path))


def test_fullchain_in_cert_file_validates_and_generates(qapp, style, tmp_path):
    """证书 PEM 内含 叶子+中间+根：解析 CA、链路完整、生成 JKS 证书链长 3。"""
    root_cert, root_key = _make_cert("GUI Root CA")
    int_cert, int_key = _make_cert("GUI Intermediate CA", root_cert, root_key)
    leaf_cert, leaf_key = _make_cert("gui.example.com", int_cert, int_key, ca=False)

    cert = tmp_path / "cert.pem"
    cert.write_bytes(_cert_pem(leaf_cert) + _cert_pem(int_cert) + _cert_pem(root_cert))
    key = tmp_path / "key.pem"
    key.write_bytes(_key_pem(leaf_key))
    out = tmp_path / "out.jks"

    w = MainWindow()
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
    listing = subprocess.run(
        ["keytool", "-list", "-v", "-keystore", str(out), "-storepass", "storepass1"],
        capture_output=True, timeout=60)
    text = listing.stdout.decode("gbk", errors="replace") + listing.stdout.decode("utf-8", errors="replace")
    assert re.search(r"chain length:\s*3|证书链长度:\s*3", text), text[:500]


def test_broken_chain_in_cert_file_blocks(qapp, style, chain_pems, tmp_path):
    """证书 PEM 内含不配套的中间 CA（同 CN 不同密钥）：断链红字、按钮禁用。"""
    cert = tmp_path / "cert.pem"
    cert.write_bytes(chain_pems["leaf_pem"] + chain_pems["other_int_pem"])
    key = tmp_path / "key.pem"
    key.write_bytes(chain_pems["leaf_key_pem"])

    w = MainWindow()
    _set_path(w.row_cert.edit, cert)
    _set_path(w.row_key.edit, key)
    w.store_pass.setText("storepass1")
    w.store_pass2.setText("storepass1")

    texts = [l.text() for l in w._status_labels]
    assert any(("断链" in t or "不配套" in t) and "签名校验失败" in t for t in texts), texts
    assert not w.btn_generate.isEnabled()
