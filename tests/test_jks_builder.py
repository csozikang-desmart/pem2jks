"""jks_builder 端到端测试：生成 JKS 并用 keytool 验证 alias 与两种密码。"""
import subprocess

import pytest

from src.jks_builder import JksBuildError, build_jks


def _keytool_ok(args):
    return subprocess.run(["keytool", *args], capture_output=True, timeout=60).returncode == 0


def test_build_jks_end_to_end(chain_pems, tmp_path):
    out = tmp_path / "out.jks"
    build_jks(chain_pems["leaf_pem"], chain_pems["leaf_key_pem"], chain_pems["ca_pem"],
              "test-alias", "storepass123", "keypass456", str(out))
    assert out.exists() and out.stat().st_size > 0
    # storepass 可打开，alias 正确
    assert _keytool_ok(["-list", "-keystore", str(out), "-storepass", "storepass123"])
    listing = subprocess.run(["keytool", "-list", "-keystore", str(out),
                              "-storepass", "storepass123"], capture_output=True).stdout.decode("utf-8", "replace")
    assert "test-alias" in listing


def test_jks_private_key_password_is_separate(chain_pems, tmp_path):
    """keypass 与 storepass 不同：certreq 用正确 keypass 成功、错误 keypass 失败。"""
    out = tmp_path / "out.jks"
    build_jks(chain_pems["leaf_pem"], chain_pems["leaf_key_pem"], chain_pems["ca_pem"],
              "a1", "storepass123", "keypass456", str(out))
    base = ["-certreq", "-alias", "a1", "-keystore", str(out), "-storepass", "storepass123"]
    assert _keytool_ok(base + ["-keypass", "keypass456"])
    assert not _keytool_ok(base + ["-keypass", "wrongpass"])


def test_build_jks_without_ca_chain(chain_pems, tmp_path):
    out = tmp_path / "out.jks"
    build_jks(chain_pems["leaf_pem"], chain_pems["leaf_key_pem"], None,
              "a2", "storepass123", "storepass123", str(out))
    assert _keytool_ok(["-list", "-keystore", str(out), "-storepass", "storepass123"])


def test_build_jks_bad_key_raises(chain_pems, tmp_path):
    out = tmp_path / "out.jks"
    with pytest.raises(Exception):
        build_jks(chain_pems["leaf_pem"], b"not a key", None, "a3", "sp", "sp", str(out))
