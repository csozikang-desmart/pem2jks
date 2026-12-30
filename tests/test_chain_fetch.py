"""chain_fetch 测试：AIA 地址提取与自动补齐逻辑（注入假 fetch，不联网）。"""
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

import pytest

from conftest import _make_cert  # 复用测试证书生成器

from src.chain_fetch import aia_ca_issuers, complete_chain, download_certs
from src.pem_parser import check_chain


def _aia_cert(cn, issuer_cert=None, issuer_key=None, ca=True, aia_url=None):
    """生成一张（可带 AIA caIssuers 扩展的）证书。"""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_name = subject if issuer_cert is None else issuer_cert.subject
    signing_key = key if issuer_cert is None else issuer_key
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer_name)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=365)))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None),
                                       critical=True)
    if aia_url:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess([x509.AccessDescription(
                x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier(aia_url))]), critical=False)
    return builder.sign(signing_key, hashes.SHA256()), key


def _three_level(aia_leaf="http://a/inter.crt", aia_inter="http://a/root.crt"):
    root, rk = _aia_cert("Root CA")
    inter, ik = _aia_cert("Inter CA", root, rk, aia_url=aia_inter)
    leaf, _ = _aia_cert("x.example.com", inter, ik, ca=False, aia_url=aia_leaf)
    return leaf, inter, root


def test_aia_ca_issuers_extracts_only_ca_issuers():
    leaf, _, _ = _three_level()
    assert aia_ca_issuers(leaf) == ["http://a/inter.crt"]


def test_aia_ca_issuers_none_when_missing():
    root, _ = _aia_cert("Root CA")
    assert aia_ca_issuers(root) == []


def test_complete_chain_adds_missing_root():
    """只提供了中间 CA：应自动下载根证书并完成链。"""
    leaf, inter, root = _three_level()
    calls = []

    def fake_fetch(url):
        calls.append(url)
        assert url == "http://a/root.crt"
        return [root]

    res = complete_chain(leaf, [inter], fetch=fake_fetch)
    assert res.added == [root]
    assert any("已自动下载" in m for m in res.messages)
    cr = check_chain(leaf, [inter, *res.added])
    assert cr.ok and not cr.warnings and not cr.errors


def test_complete_chain_fills_missing_intermediate_and_root():
    """只有叶子证书：应依次下载中间 CA 与根。"""
    leaf, inter, root = _three_level()
    mapping = {"http://a/inter.crt": [inter], "http://a/root.crt": [root]}
    res = complete_chain(leaf, [], fetch=lambda u: mapping[u])
    assert res.added == [inter, root]
    cr = check_chain(leaf, res.added)
    assert cr.ok and not cr.warnings


def test_complete_chain_rejects_impostor():
    """下载的证书验签不通过（冒名签发者）应被拒绝并给出错误。"""
    leaf, inter, root = _three_level()
    other, _ = _aia_cert("Inter CA")  # 同 CN 不同密钥
    res = complete_chain(leaf, [inter], fetch=lambda u: [other])
    assert res.added == []
    cr = check_chain(leaf, [inter])
    assert cr.ok and cr.warnings  # 仍需手动提供根
    assert any("无法签发" in e for e in res.errors)


def test_complete_chain_no_aia_reports_error():
    leaf, inter, _ = _three_level(aia_leaf=None, aia_inter=None)
    res = complete_chain(leaf, [inter], fetch=lambda u: [])
    assert res.errors
    assert any("没有可用的 AIA 下载地址" in e for e in res.errors)


def test_complete_chain_fetch_failure_reports_error():
    leaf, inter, _ = _three_level()
    def bad_fetch(url):
        raise ValueError("下载失败（http://a/root.crt）：连接超时")
    res = complete_chain(leaf, [inter], fetch=bad_fetch)
    assert res.added == []
    assert any("下载失败" in e for e in res.errors)


def test_complete_chain_already_complete():
    leaf, inter, root = _three_level()
    res = complete_chain(leaf, [inter, root], fetch=lambda u: pytest.fail("不应联网"))
    assert res.added == []
    assert any("已完整" in m for m in res.messages)


def test_complete_chain_existing_cert_not_reported_as_error():
    """AIA 下载到的证书已在证书池中：不应误报「无法签发」，但应有明确失败提示。"""
    leaf, inter, _ = _three_level(aia_inter=None)
    res = complete_chain(leaf, [inter], fetch=lambda u: [inter])
    assert res.added == []
    assert not any("无法签发" in e for e in res.errors)
    assert res.errors  # 仍应有失败提示


def test_complete_chain_cross_signed_uses_intermediate_aia():
    """交叉签名链：链尾交叉根无 AIA，但中间 CA 的 AIA 指向自签名根，应能补齐。"""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    real_root, real_root_key = _aia_cert("Root R46")
    inter, inter_key = _aia_cert("GCC Inter", real_root, real_root_key,
                                 aia_url="http://a/rootr46.crt")
    leaf, _ = _aia_cert("cross.example.com", inter, inter_key, ca=False)
    old_root, old_root_key = _aia_cert("Old Root")
    now = datetime.datetime.now(datetime.timezone.utc)
    cross_root = (x509.CertificateBuilder()
                  .subject_name(real_root.subject)          # 与真根同 subject
                  .issuer_name(old_root.subject)            # 由旧根交叉签发
                  .public_key(real_root_key.public_key())
                  .serial_number(x509.random_serial_number())
                  .not_valid_before(now - datetime.timedelta(days=1))
                  .not_valid_after(now + datetime.timedelta(days=365))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                                 critical=True)
                  .sign(old_root_key, hashes.SHA256()))

    cr = check_chain(leaf, [inter, cross_root])
    assert cr.ok and cr.warnings       # 缺旧根
    res = complete_chain(leaf, [inter, cross_root],
                         fetch=lambda u: [real_root])
    assert res.added == [real_root]
    cr2 = check_chain(leaf, [inter, cross_root, real_root])
    assert cr2.ok and not cr2.errors and not cr2.warnings
    assert any("已自动下载" in m for m in res.messages)
