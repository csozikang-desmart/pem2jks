"""AIA 自动补齐证书链：通过证书 AIA 扩展的 caIssuers 地址下载缺失的中间 CA / 根证书。

每张下载的证书必须通过签名校验才采纳；不落盘。
"""
import urllib.request
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature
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


def complete_chain(leaf_cert, ca_certs, fetch=None, max_steps: int = MAX_AIA_STEPS) -> FetchResult:
    """从当前链尾沿 AIA 地址逐级向上补齐缺失的中间 CA / 根证书。"""
    if fetch is None:
        fetch = download_certs
    result = FetchResult()
    pool = list(ca_certs)
    tried_urls: set[str] = set()
    for _ in range(max_steps):
        cr = check_chain(leaf_cert, pool)
        if cr.ok and not cr.warnings and not cr.errors:
            result.messages.append("证书链已完整，无需补齐")
            break
        chain = cr.chain
        tail = chain[-1]
        # 链尾已是自签名根（含自签名校验失败场景）则不再向上找
        if tail.subject == tail.issuer:
            break
        urls = [u for u in aia_ca_issuers(tail) if u not in tried_urls]
        if not urls:
            # 链尾无 AIA（或缺上级）时回退用叶子证书的 AIA（覆盖只选了叶子证书的场景）
            if len(chain) == 1:
                urls = [u for u in aia_ca_issuers(leaf_cert) if u not in tried_urls]
            if not urls:
                result.errors.append(
                    f"无法自动补齐：证书「{_cn(tail)}」没有可用的 AIA 下载地址")
                break
        progress = False
        for url in urls:
            tried_urls.add(url)
            if len(result.added) >= max_steps:
                break
            try:
                certs = fetch(url)
            except ValueError as e:
                result.errors.append(str(e))
                continue
            matched = next((c for c in certs if _verify_issuer(tail, c)), None)
            if matched is None:
                if certs:
                    result.errors.append(
                        f"下载的证书「{_cn(certs[0])}」无法签发「{_cn(tail)}」，已忽略")
                else:
                    result.errors.append(f"下载内容中没有证书（{url}）")
                continue
            pool.append(matched)
            result.added.append(matched)
            result.messages.append(f"已自动下载：{_cn(matched)}（来源 {url}）")
            progress = True
            break
        if not progress:
            break
    else:
        result.errors.append(f"自动补齐超过 {max_steps} 步仍未完成，请手动提供 CA 链")
    return result
