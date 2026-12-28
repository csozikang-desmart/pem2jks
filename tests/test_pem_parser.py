"""pem_parser 解析与匹配测试。"""
import pytest

from src.pem_parser import cert_display, key_matches_cert, load_certificates, load_private_key


def test_load_certificates_returns_subject(chain_pems):
    certs = load_certificates(chain_pems["leaf_pem"])
    assert certs[0].subject.rfc4514_string() == "CN=test.example.com"


def test_load_certificates_garbage_raises(chain_pems):
    with pytest.raises(ValueError):
        load_certificates(b"not a pem at all")


def test_load_private_key_ok(chain_pems):
    key = load_private_key(chain_pems["leaf_key_pem"], password=None)
    assert key is not None


def test_load_encrypted_key_without_password_raises_hint(chain_pems):
    with pytest.raises(ValueError, match="私钥已加密"):
        load_private_key(chain_pems["leaf_key_encrypted_pem"], password=None)


def test_load_encrypted_key_wrong_password_raises(chain_pems):
    with pytest.raises(ValueError, match="密码错误"):
        load_private_key(chain_pems["leaf_key_encrypted_pem"], password=b"wrong")


def test_load_encrypted_key_correct_password(chain_pems):
    key = load_private_key(chain_pems["leaf_key_encrypted_pem"], password=b"keyfile-secret")
    assert key is not None


def test_key_matches_cert(chain_pems):
    key = load_private_key(chain_pems["leaf_key_pem"], password=None)
    leaf = load_certificates(chain_pems["leaf_pem"])[0]
    assert key_matches_cert(key, leaf)


def test_key_mismatch_detected(chain_pems):
    key = load_private_key(chain_pems["other_leaf_key_pem"], password=None)
    leaf = load_certificates(chain_pems["leaf_pem"])[0]
    assert not key_matches_cert(key, leaf)


def test_cert_display_fields(chain_pems):
    leaf = load_certificates(chain_pems["leaf_pem"])[0]
    d = cert_display(leaf)
    assert d["cn"] == "test.example.com"
    assert d["not_before"] and d["not_after"] and d["issuer"]
