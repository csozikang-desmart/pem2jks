"""PEM 证书/私钥解析、匹配校验、证书链完整性检查。纯逻辑，无 GUI 依赖。"""
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID


@dataclass
class CheckResult:
    """链检查结果：errors 阻止生成，warnings 仅提示。"""
    ok: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    info: list[str] = field(default_factory=list)
    chain: list = field(default_factory=list)  # 从叶子到根的证书序列


def load_certificates(pem_data: bytes) -> list:
    """解析 PEM 中全部证书，失败抛 ValueError。"""
    try:
        certs = x509.load_pem_x509_certificates(pem_data)
    except Exception as e:
        raise ValueError(f"证书文件格式不正确：{e}") from e
    if not certs:
        raise ValueError("未在文件中找到证书")
    return certs


def load_private_key(pem_data: bytes, password: bytes | None = None):
    """解析 PEM 私钥（PKCS8 / 传统 RSA / EC）。加密私钥需提供密码。"""
    try:
        return serialization.load_pem_private_key(pem_data, password=password)
    except TypeError as e:
        raise ValueError("私钥已加密，请填写「私钥文件密码」后重试") from e
    except Exception as e:
        if password is not None:
            raise ValueError("私钥文件密码错误，或私钥格式不受支持") from e
        raise ValueError(f"无法解析私钥文件：{e}") from e


def key_matches_cert(key, cert) -> bool:
    """比较私钥公钥与证书公钥的 DER 编码是否一致。"""
    pub = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    return key.public_key().public_bytes(*pub) == cert.public_key().public_bytes(*pub)


def _cn(cert) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else cert.subject.rfc4514_string()


def cert_display(cert) -> dict:
    """提取展示信息：CN、签发者、有效期。"""
    try:
        nb = cert.not_valid_before_utc.strftime("%Y-%m-%d")
        na = cert.not_valid_after_utc.strftime("%Y-%m-%d")
    except AttributeError:  # 兼容旧版 cryptography
        nb = cert.not_valid_before.strftime("%Y-%m-%d")
        na = cert.not_valid_after.strftime("%Y-%m-%d")
    return {"cn": _cn(cert), "issuer": cert.issuer.rfc4514_string(),
            "not_before": nb, "not_after": na}
