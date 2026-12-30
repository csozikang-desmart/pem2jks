"""AIA 自动补齐证书链：通过证书 AIA 扩展的 caIssuers 地址下载缺失的中间 CA / 根证书。

每张下载的证书必须通过签名校验才采纳；不落盘。
"""
import urllib.request
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID

from src.pem_parser import _cn, check_chain

USER_AGENT = "pem2jks/1.0"
DOWNLOAD_TIMEOUT = 10  # 秒
MAX_AIA_STEPS = 5


@dataclass
class FetchResult:
    added: list = field(default_factory=list)      # 新增的证书
    messages: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def aia_ca_issuers(cert) -> list[str]:
    """取证书 AIA 扩展中 caIssuers 方法的 http/https 下载地址（忽略 OCSP）。"""
    try:
        aia = cert.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
    except x509.ExtensionNotFound:
        return []
    urls = []
    for desc in aia:
        if desc.access_method._name != "caIssuers":
            continue
        loc = desc.access_location
        if isinstance(loc, x509.UniformResourceIdentifier):
            u = loc.value
            if u.startswith(("http://", "https://")):
                urls.append(u)
    return urls


def download_certs(url: str, timeout: float = DOWNLOAD_TIMEOUT) -> list[x509.Certificate]:
    """下载 PEM 或 DER 证书文件，返回证书列表。失败抛 ValueError（中文消息）。"""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        data = urllib.request.urlopen(req, timeout=timeout).read()
    except Exception as e:
        raise ValueError(f"下载失败（{url}）：{e}") from e
    try:
        certs = x509.load_pem_x509_certificates(data)
        if certs:
            return certs
    except Exception:
        pass
    try:
        return [x509.load_der_x509_certificate(data)]
    except Exception as e:
        raise ValueError(f"下载内容不是证书（{url}）") from e


def _verify_issuer(child, candidate) -> bool:
    """candidate 是否为 child 的签发者：名字匹配 + 签名验签通过。"""
    if child.issuer != candidate.subject:
        return False
    try:
        child.verify_directly_issued_by(candidate)
        return True
    except (InvalidSignature, ValueError):
        return False


def _chain_complete(cr) -> bool:
    return bool(cr.ok and not cr.errors and not cr.warnings)


def complete_chain(leaf_cert, ca_certs, fetch=None, max_steps: int = MAX_AIA_STEPS) -> FetchResult:
    """沿证书 AIA 地址自动补齐缺失的中间 CA / 根证书。

    候选地址顺序：当前链尾证书 → 链中其余证书（交叉签名链场景下链尾证书常无
    caIssuers，而中间 CA 的 AIA 指向自签名根）。每张下载证书须满足其一才采纳：
    能签发链尾，或加入后整条链变完整（可绕过交叉签名走另一条路径到自签名根）。
    """
    if fetch is None:
        fetch = download_certs
    result = FetchResult()
    pool = list(ca_certs)
    tried_urls: set[str] = set()
    for _ in range(max_steps):
        cr = check_chain(leaf_cert, pool)
        if _chain_complete(cr):
            result.messages.append("证书链已完整，无需补齐")
            break
        chain = cr.chain
        tail = chain[-1]
        # 链尾已是自签名根（含自签名校验失败场景）则不再向上找
        if tail.subject == tail.issuer:
            break
        urls: list[str] = []
        for c in [tail, *reversed(chain[:-1])]:
            for u in aia_ca_issuers(c):
                if u not in tried_urls and u not in urls:
                    urls.append(u)
        if not urls:
            result.errors.append(
                f"无法自动补齐：证书「{_cn(tail)}」及其上级证书均没有可用的 AIA 下载地址")
            break
        progress = False
        for url in urls:
            if len(result.added) >= max_steps:
                break
            tried_urls.add(url)
            try:
                certs = fetch(url)
            except ValueError as e:
                result.errors.append(str(e))
                continue
            existing = {c.public_bytes(serialization.Encoding.DER) for c in pool}
            accepted = None
            fresh: list = []  # 池中尚不存在的新证书
            for c in certs:
                if c.public_bytes(serialization.Encoding.DER) in existing:
                    continue
                fresh.append(c)
                if _verify_issuer(tail, c) or _chain_complete(check_chain(leaf_cert, pool + [c])):
                    accepted = c
                    break
            if accepted is None:
                if fresh:
                    result.errors.append(
                        f"下载的证书「{_cn(fresh[0])}」（{url}）无法签发「{_cn(tail)}」"
                        f"也无法补齐证书链，已忽略")
                elif not certs:
                    result.errors.append(f"下载内容中没有证书（{url}）")
                # 下载到的证书都已在证书池中：静默跳过，不报错
                continue
            pool.append(accepted)
            result.added.append(accepted)
            result.messages.append(f"已自动下载：{_cn(accepted)}（来源 {url}）")
            progress = True
            break
        if not progress:
            break
    # 收尾复核：恰好用满步数时链已完整则不误报
    cr = check_chain(leaf_cert, pool)
    if _chain_complete(cr):
        if "证书链已完整，无需补齐" not in result.messages:
            result.messages.append("证书链已完整")
    elif not result.errors:
        if result.added:
            result.errors.append(f"自动补齐超过 {max_steps} 步仍未完成，请手动提供 CA 链")
        else:
            result.errors.append("未找到可补齐证书链的缺失证书，请手动提供 CA 链")
    return result
