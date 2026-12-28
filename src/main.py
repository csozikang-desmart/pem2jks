"""PEM → JKS 证书转换工具 主界面。"""
import os
import sys

from PySide6.QtWidgets import (
    QApplication, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QPushButton, QVBoxLayout, QWidget,
)
from cryptography.hazmat.primitives import serialization

from src.jks_builder import JksBuildError, build_jks
from src.env_check import check_environment
from src.pem_parser import (
    cert_display, check_chain, key_matches_cert, load_certificates, load_private_key)
from src.styles import QSS

CERT_TYPES = "证书文件 (*.pem *.crt *.cer);;所有文件 (*.*)"
KEY_TYPES = "私钥文件 (*.pem *.key);;所有文件 (*.*)"
CA_TYPES = "CA 链文件 (*.pem);;所有文件 (*.*)"

COLOR_OK = "#15803D"
COLOR_WARN = "#B45309"
COLOR_ERR = "#B91C1C"
COLOR_INFO = "#0F172A"


def _pem_key_is_encrypted(pem_data: bytes) -> bool:
    """判断 PEM 私钥是否已加密：无需密码即可加载则为未加密。"""
    try:
        serialization.load_pem_private_key(pem_data, password=None)
        return False
    except TypeError:  # Password was not given but private key is encrypted
        return True


class FileRow(QWidget):
    """文件选择行：标签 + 只读输入框 + 浏览按钮。"""

    def __init__(self, title, file_types, save_mode=False, parent=None):
        super().__init__(parent)
        self.file_types = file_types
        self.save_mode = save_mode
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lab = QLabel(title)
        lab.setObjectName("cardLabel")
        lab.setMinimumWidth(110)
        self.edit = QLineEdit()
        self.edit.setReadOnly(True)
        self.edit.setPlaceholderText("点击右侧按钮选择文件" if not save_mode else "选择输出路径")
        btn = QPushButton("浏览…")
        btn.setObjectName("browse")
        btn.clicked.connect(self._browse)
        lay.addWidget(lab)
        lay.addWidget(self.edit, 1)
        lay.addWidget(btn)

    def _browse(self):
        if self.save_mode:
            path, _ = QFileDialog.getSaveFileName(
                self, "选择输出路径", "", self.file_types)
        else:
            path, _ = QFileDialog.getOpenFileName(self, "选择文件", "", self.file_types)
        if path:
            self.edit.setText(path)

    def path(self) -> str:
        return self.edit.text().strip()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PEM → JKS 证书转换工具")
        self.resize(720, 480)
        self._status_labels: list[QLabel] = []
        self._default_alias = ""
        self._keyfile_locked = False  # 当前私钥文件已加密、需输入文件密码
        self._build_ui()
        self._env = check_environment()
        self._env_ok = self._env.java_ok and self._env.python_ok
        self._show_env()

    # ---------- UI 构建 ----------
    def _build_ui(self):
        central = QWidget()
        central.setObjectName("central")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(24, 16, 24, 16)
        root.setSpacing(8)

        # 标题与副标题同行，压缩纵向空间
        head = QHBoxLayout()
        head.setContentsMargins(0, 0, 0, 0)
        title = QLabel("PEM → JKS 证书转换工具")
        title.setObjectName("title")
        subtitle = QLabel("校验证书与私钥匹配 · 检查证书链完整性 · 私钥密码自定义")
        subtitle.setObjectName("subtitle")
        head.addWidget(title)
        head.addStretch(1)
        head.addWidget(subtitle)
        root.addLayout(head)

        card = QFrame()
        card.setObjectName("card")
        root.addWidget(card, 1)
        form = QVBoxLayout(card)
        form.setContentsMargins(18, 14, 18, 14)
        form.setSpacing(7)

        self.row_cert = FileRow("证书文件", CERT_TYPES)
        form.addWidget(self.row_cert)

        self.row_key = FileRow("私钥文件", KEY_TYPES)
        form.addWidget(self.row_key)

        # 加密私钥的文件密码（默认隐藏）
        self.keyfile_pass = QLineEdit()
        self.keyfile_pass.setEchoMode(QLineEdit.Password)
        self.keyfile_pass.setPlaceholderText("该私钥文件已加密，请输入其密码")
        self.keyfile_pass.setVisible(False)
        form.addWidget(self.keyfile_pass)

        self.row_ca = FileRow("CA 链（可选）", CA_TYPES)
        form.addWidget(self.row_ca)

        sep = QFrame(); sep.setObjectName("separator"); sep.setFrameShape(QFrame.HLine)
        form.addWidget(sep)

        grid = QHBoxLayout()
        left = QVBoxLayout()
        left.addWidget(self._card_label("别名 Alias"))
        self.alias_edit = QLineEdit()
        self.alias_edit.setPlaceholderText("留空自动取证书 CN")
        left.addWidget(self.alias_edit)
        right = QVBoxLayout()
        right.addWidget(self._card_label("输出路径（.jks）"))
        self.row_out = FileRow("输出路径", "JKS Keystore (*.jks)", save_mode=True)
        right.addWidget(self.row_out)
        grid.addLayout(left, 1)
        grid.addLayout(right, 2)
        form.addLayout(grid)

        # 密码行内联标签，各占一行
        store_lay, self.store_pass, self.store_pass2 = self._password_row("Keystore 密码")
        form.addLayout(store_lay)

        key_lay, self.key_pass, self.key_pass2 = self._password_row("私钥密码（留空同 Keystore）")
        form.addLayout(key_lay)

        self.env_label = QLabel()
        self.env_label.setObjectName("envLabel")
        self.env_label.setWordWrap(True)
        form.addWidget(self.env_label)

        self.status_box = QVBoxLayout()
        form.addLayout(self.status_box)

        btn_row = QHBoxLayout()
        self.btn_generate = QPushButton("校验并生成 JKS")
        self.btn_generate.setObjectName("generate")
        self.btn_generate.setEnabled(False)
        self.btn_generate.clicked.connect(self._generate)
        self.btn_open = QPushButton("打开所在文件夹")
        self.btn_open.setObjectName("openFolder")
        self.btn_open.setVisible(False)
        self.btn_open.clicked.connect(self._open_folder)
        btn_row.addWidget(self.btn_generate, 2)
        btn_row.addWidget(self.btn_open, 1)
        form.addLayout(btn_row)

        # 信号
        for row in (self.row_cert, self.row_key, self.row_ca, self.row_out):
            row.edit.textChanged.connect(self._validate)
        for w in (self.alias_edit, self.store_pass, self.store_pass2,
                  self.key_pass, self.key_pass2, self.keyfile_pass):
            w.textChanged.connect(self._validate)
        self.keyfile_pass.setVisible(False)

    def _card_label(self, text):
        lab = QLabel(text)
        lab.setObjectName("cardLabel")
        return lab

    def _password_row(self, label_text):
        lay = QHBoxLayout()
        lab = QLabel(label_text)
        lab.setObjectName("cardLabel")
        lab.setMinimumWidth(110)
        lay.addWidget(lab)
        p1 = QLineEdit(); p1.setEchoMode(QLineEdit.Password)
        p1.setPlaceholderText("密码")
        p2 = QLineEdit(); p2.setEchoMode(QLineEdit.Password)
        p2.setPlaceholderText("确认密码")
        lay.addWidget(p1, 1); lay.addWidget(p2, 1)
        return lay, p1, p2

    def _show_env(self):
        """常驻显示环境检查结果：满足绿字，不满足红字。"""
        e = self._env
        if self._env_ok:
            self.env_label.setText(
                f"环境检查：Java {e.java_version} ✓ · Python {e.python_version} ✓")
            self.env_label.setStyleSheet(f"color: {COLOR_OK}; font-size: 12px;")
        else:
            self.env_label.setText("环境检查：" + "；".join(e.errors))
            self.env_label.setStyleSheet(f"color: {COLOR_ERR}; font-size: 12px;")

    # ---------- 校验 ----------
    def _read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def _clear_status(self):
        for lab in self._status_labels:
            lab.deleteLater()
        self._status_labels.clear()

    def _add_status(self, text, color):
        lab = QLabel(text)
        lab.setWordWrap(True)
        lab.setStyleSheet(f"color: {color}; font-size: 13px;")
        self.status_box.addWidget(lab)
        self._status_labels.append(lab)

    def _validate(self):
        self._clear_status()
        self.btn_open.setVisible(False)
        self._keyfile_locked = False
        errors: list[str] = []
        warnings: list[str] = []
        leaf = None
        cert_pem = key_pem = ca_pem = None
        ca_pool = []  # 参与链路校验的 CA 证书：证书文件中的附加证书 + CA 链文件

        cert_path = self.row_cert.path()
        key_path = self.row_key.path()
        ca_path = self.row_ca.path()

        if cert_path:
            try:
                cert_pem = self._read(cert_path)
                certs = load_certificates(cert_pem)
                leaf = certs[0]
                d = cert_display(leaf)
                self._default_alias = d["cn"]
                self._add_status(
                    f"证书：{d['cn']}（有效期 {d['not_before']} ~ {d['not_after']}）", COLOR_OK)
                if len(certs) > 1:
                    ca_pool.extend(certs[1:])
                    self._add_status(
                        f"证书文件中包含 {len(certs) - 1} 张 CA 证书，已解析并参与链路校验", COLOR_OK)
            except (ValueError, OSError) as e:
                errors.append(f"证书文件解析失败：{e}")

        if key_path:
            try:
                key_pem = self._read(key_path)
                encrypted = _pem_key_is_encrypted(key_pem)
                self._keyfile_locked = encrypted
                self.keyfile_pass.setVisible(encrypted)
                if not encrypted and self.keyfile_pass.text():
                    # 切换为未加密私钥时清空残留的旧密码，避免后续误判
                    # （blockSignals 防止 clear() 的 textChanged 触发 _validate 重入）
                    self.keyfile_pass.blockSignals(True)
                    self.keyfile_pass.clear()
                    self.keyfile_pass.blockSignals(False)
                if encrypted and not self.keyfile_pass.text():
                    self._add_status("私钥文件已加密，请填写「私钥文件密码」后重试", COLOR_WARN)
                else:
                    pwd = self.keyfile_pass.text().encode("utf-8") or None
                    key = load_private_key(key_pem, password=pwd)
                    if leaf is not None:
                        if key_matches_cert(key, leaf):
                            self._add_status("证书与私钥匹配 ✓", COLOR_OK)
                        else:
                            errors.append("证书与私钥不匹配！请确认两个文件属于同一套证书")
            except ValueError as e:
                if "私钥已加密" in str(e):
                    self._keyfile_locked = True
                    self.keyfile_pass.setVisible(True)
                    self._add_status(str(e), COLOR_WARN)
                else:
                    errors.append(str(e))
            except OSError as e:
                errors.append(f"无法读取私钥文件：{e}")

        if ca_path:
            try:
                ca_pool.extend(load_certificates(self._read(ca_path)))
            except (ValueError, OSError) as e:
                errors.append(f"CA 链文件解析失败：{e}")

        if ca_pool and leaf is not None:
            cr = check_chain(leaf, ca_pool)
            errors.extend(cr.errors)
            warnings.extend(cr.warnings)
            if not cr.errors and not cr.warnings:
                self._add_status(
                    f"证书链完整（叶子 → 中间 CA → 根，共 {len(cr.chain)} 级）✓", COLOR_OK)

        # 密码检查
        storepass = self.store_pass.text()
        keypass = self.key_pass.text()
        if storepass and storepass != self.store_pass2.text():
            errors.append("Keystore 密码与确认密码不一致")
        if keypass and keypass != self.key_pass2.text():
            errors.append("私钥密码与确认密码不一致")

        for w in warnings:
            self._add_status(w, COLOR_WARN)
        for e in errors:
            self._add_status(e, COLOR_ERR)

        ready = bool(cert_pem and key_pem and not errors
                     and bool(storepass) and storepass == self.store_pass2.text()
                     and (not keypass or keypass == self.key_pass2.text())
                     and (not self._keyfile_locked or bool(self.keyfile_pass.text()))
                     and self._env_ok)
        self.btn_generate.setEnabled(ready)

    # ---------- 生成 ----------
    def _generate(self):
        alias = self.alias_edit.text().strip() or self._default_alias or "imported"
        storepass = self.store_pass.text()
        keypass = self.key_pass.text() or storepass
        out_path = self.row_out.path()
        if not out_path:
            out_path = os.path.join(
                os.path.dirname(self.row_cert.path()) or ".",
                (self._default_alias or "keystore") + ".jks")
        if not out_path.lower().endswith(".jks"):
            out_path += ".jks"
        try:
            key_pem = self._read(self.row_key.path())
            if self._keyfile_locked and self.keyfile_pass.text():
                # 加密私钥：先解密并转为无加密的 PKCS8，再交给 build_jks
                key = load_private_key(
                    key_pem, password=self.keyfile_pass.text().encode("utf-8"))
                key_pem = key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption())
            # 证书文件中的附加 CA 证书 + CA 链文件，一并导入 JKS
            cert_all = load_certificates(self._read(self.row_cert.path()))
            ca_pem = b"".join(
                c.public_bytes(serialization.Encoding.PEM) for c in cert_all[1:])
            if self.row_ca.path():
                ca_pem += self._read(self.row_ca.path())
            build_jks(self._read(self.row_cert.path()), key_pem,
                      ca_pem or None, alias, storepass, keypass, out_path)
        except (JksBuildError, ValueError, OSError) as e:
            self._add_status(f"生成失败：{e}", COLOR_ERR)
            return
        except Exception as e:  # 未知异常也中文兜底
            self._add_status(f"生成失败：发生意外错误：{e}", COLOR_ERR)
            return
        self._add_status(f"生成成功：{out_path}（别名 {alias}）", COLOR_OK)
        self._open_path = os.path.dirname(out_path) or "."
        self.btn_open.setVisible(True)

    def _open_folder(self):
        os.startfile(self._open_path)


def main():
    app = QApplication(sys.argv)
    app.setStyleSheet(QSS)
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
