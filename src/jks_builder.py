"""JKS 构建：cryptography 打包 PKCS12（中间格式）→ keytool 转 JKS → keytool 自检。"""
import os
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import PrivateFormat, pkcs12

from src.env_check import find_keytool

KEYTOOL_TIMEOUT = 60  # 秒


class JksBuildError(Exception):
    """生成 JKS 过程中可向用户展示的错误。"""


def _legacy_p12_encryption(password: bytes):
    """legacy PBESv1（3DES + HMAC-SHA1）：Java 8 与 Java 17 的 keytool 都能读取。"""
    return (PrivateFormat.PKCS12.encryption_builder()
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(password))


def _run_keytool(args: list[str]) -> subprocess.CompletedProcess:
    exe = find_keytool() or "keytool"
    try:
        return subprocess.run(
            [exe, *args], capture_output=True, timeout=KEYTOOL_TIMEOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except FileNotFoundError as e:
        raise JksBuildError("未找到 keytool，请确认本机已安装 Java (JDK) 并加入 PATH") from e
    except subprocess.TimeoutExpired as e:
        raise JksBuildError("keytool 执行超时") from e


def build_jks(cert_pem: bytes, key_pem: bytes, ca_pem: bytes | None,
              alias: str, storepass: str, keypass: str, out_path: str) -> str:
    """生成 JKS。私钥密码（keypass）可与 keystore 密码（storepass）不同。返回 out_path。"""
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
        cert = x509.load_pem_x509_certificates(cert_pem)[0]
        cas = x509.load_pem_x509_certificates(ca_pem) if ca_pem else None
    except (ValueError, TypeError) as e:
        raise JksBuildError(str(e)) from e

    p12_bytes = pkcs12.serialize_key_and_certificates(
        alias.encode("utf-8"), key, cert, cas,
        encryption_algorithm=_legacy_p12_encryption(storepass.encode("utf-8")),
    )

    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".p12")
    try:
        with os.fdopen(tmp_fd, "wb") as f:
            f.write(p12_bytes)
        proc = _run_keytool([
            "-importkeystore", "-noprompt",
            "-srckeystore", tmp_path, "-srcstoretype", "PKCS12",
            "-srcstorepass", storepass,
            "-destkeystore", out_path, "-deststoretype", "JKS",
            "-deststorepass", storepass, "-destkeypass", keypass,
            "-alias", alias,
        ])
        if proc.returncode != 0:
            # 中文 Windows 下 keytool 输出为 GBK；非 GBK 环境回退 UTF-8
            raw = proc.stdout + proc.stderr
            try:
                msg = raw.decode("gbk")
            except UnicodeDecodeError:
                msg = raw.decode("utf-8", errors="replace")
            raise JksBuildError(f"keytool 转换失败：{msg.strip()}")
        verify_jks(out_path, storepass)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass  # Windows 下偶发文件占用：清理失败不应把已成功的结果报成失败
    return out_path


def verify_jks(path: str, storepass: str) -> None:
    """生成后自检：keytool 能用 storepass 打开 JKS。"""
    proc = _run_keytool(["-list", "-keystore", path, "-storepass", storepass])
    if proc.returncode != 0:
        raise JksBuildError("生成的 JKS 无法通过 keytool 校验，请检查密码或重新生成")
