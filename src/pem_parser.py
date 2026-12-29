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
        # cryptography 对「密码已给出但私钥未加密」同样抛 TypeError，应忽略密码重试
        if password is not None and "not encrypted" in str(e):
            return serialization.load_pem_private_key(pem_data, password=None)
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


def _cert_der(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _verify_issued_by(cert, issuer) -> bool:
    """校验 cert 确由 issuer 签发（签名校验）。名字不匹配返回 False，签名不符抛 InvalidSignature。"""
    if cert.issuer != issuer.subject:
        return False
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except InvalidSignature:
        raise
    except ValueError:
        # 不支持的签名算法等
        return False


def check_chain(leaf_cert, ca_certs) -> CheckResult:
    """从叶子证书逐级向上构建链。

    在全部候选签发者中搜索能到达「自签名根」的完整路径并优先采用；
    找不到完整路径时取最长路径，并按终止原因给出错误或警告：
    - issuer 名字匹配但签名校验失败 → error（断链）
    - 叶子找不到任何上级 → error（链与证书不配套）
    - 链条止于非自签名的中间 CA → warning（缺根）
    """
    result = CheckResult(ok=True)
    pool = list(ca_certs)
    leaf_der = _cert_der(leaf_cert)

    def explore(current, chain, remaining):
        """深度优先搜索全部上级路径，返回 (完整链列表, 死路列表)。

        完整链 = 终止于验签通过的自签名根；死路带 reason：
        missing（无上级）/ sigfail（同名验签失败）/ selfsigfail（根自签名校验失败）。
        """
        if current.subject == current.issuer:
            try:
                current.verify_directly_issued_by(current)
                return [chain], []
            except (InvalidSignature, ValueError):
                return [], [{"chain": chain, "reason": "selfsigfail"}]
        candidates = [(i, c) for i, c in enumerate(remaining)
                      if c.subject == current.issuer]
        if not candidates:
            return [], [{"chain": chain, "reason": "missing"}]
        completed, dead = [], []
        verified = False
        for idx, cand in candidates:
            try:
                ok = _verify_issued_by(current, cand)
            except InvalidSignature:
                ok = False
            if not ok:
                continue
            verified = True
            rest = remaining[:idx] + remaining[idx + 1:]
            comp, d = explore(cand, chain + [cand], rest)
            completed.extend(comp)
            dead.extend(d)
        if not verified:
            dead.append({"chain": chain, "reason": "sigfail"})
        return completed, dead

    completed, dead = explore(leaf_cert, [leaf_cert], pool)
    if completed:
        # 有完整链（到达自签名根）：采用第一条，交叉签名的多余证书不再提示
        chain = completed[0]
    else:
        best = max(dead, key=lambda d: len(d["chain"]))
        chain = best["chain"]
        if best["reason"] == "selfsigfail":
            result.warnings.append("根证书自签名校验失败")
        elif best["reason"] == "sigfail":
            result.errors.append(
                f"CA 链断链：「{chain[-1].issuer.rfc4514_string()}」与"
                f"「{_cn(chain[-1])}」名字匹配但签名校验失败")
        elif len(chain) == 1:
            result.errors.append(
                f"CA 链与证书不配套：找不到由「{chain[-1].issuer.rfc4514_string()}」"
                f"签发的上级证书")
        else:
            result.warnings.append(
                f"未提供根证书：链条止于中间 CA「{_cn(chain[-1])}」，如需完整链请补充根证书")
    result.chain = chain
    used = {id(c) for c in chain[1:]}
    # 剩余未接入链条的证书给出提示（完整链场景下多余证书多为交叉签名替代证书，不提示）
    for extra in pool:
        if id(extra) in used:
            continue
        if _cert_der(extra) == leaf_der:
            result.warnings.append("CA 链中包含与叶子证书重复的证书")
        elif not completed:
            result.warnings.append(f"CA 链中存在未接入链条的证书：「{_cn(extra)}」")
    if result.errors:
        result.ok = False
    return result
