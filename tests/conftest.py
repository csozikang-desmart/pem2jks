"""测试证书 fixtures：自建 Root CA → Intermediate CA → 叶子证书。"""
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _make_cert(cn, issuer_cert=None, issuer_key=None, ca=True):
    """签发一张证书。issuer_cert 为 None 时自签名（作为 Root）。"""
    key = _make_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_name = subject if issuer_cert is None else issuer_cert.subject
    signing_key = key if issuer_cert is None else issuer_key
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
    )
    if ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(signing_key, hashes.SHA256()), key


def _key_pem(key, passphrase=None):
    if passphrase:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase.encode()))
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


def _cert_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture(scope="session")
def chain_pems():
    """完整三级链 + 配套私钥 + 干扰用第二套链（用于不匹配/断链测试）。"""
    root_cert, root_key = _make_cert("Test Root CA")
    int_cert, int_key = _make_cert("Test Intermediate CA", root_cert, root_key)
    leaf_cert, leaf_key = _make_cert("test.example.com", int_cert, int_key, ca=False)
    # 第二套独立链：叶子证书与主链叶子同名不同签发者，用于断链测试
    other_root_cert, other_root_key = _make_cert("Other Root CA")
    other_int_cert, other_int_key = _make_cert(
        "Test Intermediate CA", other_root_cert, other_root_key)  # 同 CN 不同密钥
    other_leaf_cert, other_leaf_key = _make_cert(
        "test.example.com", other_int_cert, other_int_key, ca=False)
    return {
        "leaf_pem": _cert_pem(leaf_cert),
        "leaf_key_pem": _key_pem(leaf_key),
        "leaf_key_encrypted_pem": _key_pem(leaf_key, "keyfile-secret"),
        "ca_pem": _cert_pem(int_cert) + _cert_pem(root_cert),
        "root_pem": _cert_pem(root_cert),
        "int_pem": _cert_pem(int_cert),
        "other_leaf_pem": _cert_pem(other_leaf_cert),
        "other_leaf_key_pem": _key_pem(other_leaf_key),
        "other_int_pem": _cert_pem(other_int_cert),
    }
