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


def test_load_unencrypted_key_with_password_succeeds(chain_pems):
    """未加密私钥 + 传入 password：不应报「私钥已加密」，应成功返回。"""
    key = load_private_key(chain_pems["leaf_key_pem"], password=b"whatever")
    assert key is not None


def test_load_encrypted_key_with_password_succeeds(chain_pems):
    """加密私钥 + 传入 password：直接成功，不进入「忽略密码重试」分支。"""
    key = load_private_key(chain_pems["leaf_key_encrypted_pem"], password=b"keyfile-secret")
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


# ---- 证书链检查 ----
from src.pem_parser import check_chain


def _leaf(ca_pems):
    return load_certificates(ca_pems["leaf_pem"])[0]


def _load_list(pem):
    return load_certificates(pem)


def test_chain_full_ok(chain_pems):
    r = check_chain(_leaf(chain_pems), _load_list(chain_pems["ca_pem"]))
    assert r.ok and not r.errors and not r.warnings
    assert len(r.chain) == 3  # leaf -> intermediate -> root


def test_chain_missing_root_warns(chain_pems):
    r = check_chain(_leaf(chain_pems), _load_list(chain_pems["int_pem"]))
    assert r.ok and not r.errors and r.warnings
    assert any("未提供根证书" in w for w in r.warnings)


def test_chain_broken_names_match_sig_fails(chain_pems):
    # 干扰链的中间 CA 与主链中间 CA 同 CN，但密钥不同 → 名字匹配、签名不符
    r = check_chain(_leaf(chain_pems), _load_list(chain_pems["other_int_pem"]))
    assert any("断链" in e or "签名" in e for e in r.errors)
    assert not r.ok


def test_chain_no_ca_at_all(chain_pems):
    r = check_chain(_leaf(chain_pems), [])
    assert any("不配套" in e for e in r.errors)


def test_chain_duplicate_leaf_warning(chain_pems):
    ca_pems = chain_pems["leaf_pem"] + chain_pems["ca_pem"]
    r = check_chain(_leaf(chain_pems), _load_list(ca_pems))
    assert any("重复" in w for w in r.warnings)
    assert not r.errors


def test_chain_cross_signed_prefers_self_signed_root():
    """真实场景：证书文件带交叉签名链（交叉根 → 缺旧根），另提供自签名真根时，
    应优先走完整链（叶子→中间→真根），不报缺根、不提示多余证书。"""
    import datetime
    import os
    import sys

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    sys.path.insert(0, os.path.dirname(__file__))
    from conftest import _make_cert

    real_root, real_root_key = _make_cert("R46 Root")
    inter, inter_key = _make_cert("GCC Inter", real_root, real_root_key)
    leaf, _ = _make_cert("cross.example.com", inter, inter_key, ca=False)
    old_root, old_root_key = _make_cert("Old Root R3")
    now = datetime.datetime.now(datetime.timezone.utc)
    cross_root = (x509.CertificateBuilder()
                  .subject_name(real_root.subject)
                  .issuer_name(old_root.subject)
                  .public_key(real_root_key.public_key())
                  .serial_number(x509.random_serial_number())
                  .not_valid_before(now - datetime.timedelta(days=1))
                  .not_valid_after(now + datetime.timedelta(days=365))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                                 critical=True)
                  .sign(old_root_key, hashes.SHA256()))

    # 仅交叉签名链：缺旧根（warning，不阻止）
    r = check_chain(leaf, [inter, cross_root])
    assert r.ok and not r.errors
    assert any("未提供根证书" in w for w in r.warnings)

    # 提供自签名真根（排在交叉根之后）：应走完整链，无任何警告
    r = check_chain(leaf, [inter, cross_root, real_root])
    assert r.ok and not r.errors and not r.warnings, r.warnings
    assert len(r.chain) == 3
    assert r.chain[-1].subject == real_root.subject
    assert r.chain[-1].subject == r.chain[-1].issuer
