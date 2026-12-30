"""PEM → JKS 证书转换工具 主界面（Tkinter，Python 标准库，无第三方 GUI 依赖）。"""
import os
import threading
import tkinter as tk
from tkinter import filedialog

from cryptography.hazmat.primitives import serialization

from src.chain_fetch import complete_chain
from src.env_check import check_environment
from src.jks_builder import JksBuildError, build_jks
from src.pem_parser import (
    cert_display, check_chain, key_matches_cert, load_certificates, load_private_key)

CERT_TYPES = [("所有文件", "*.*"), ("证书文件", "*.pem *.crt *.cer")]
KEY_TYPES = [("所有文件", "*.*"), ("私钥文件", "*.pem *.key")]
CA_TYPES = [("所有文件", "*.*"), ("CA 链文件", "*.pem *.crt *.cer")]
JKS_TYPES = [("JKS Keystore", "*.jks")]

COLOR_OK = "#1B7A3D"
COLOR_WARN = "#B45309"
COLOR_ERR = "#B42318"
COLOR_INFO = "#1F2937"

# 商务风格配色：藏蓝标题栏 + 浅灰背景 + 白色卡片
HEADER_START = "#14273F"
HEADER_END = "#223F60"
HEADER_LINE = "#2F6DB5"
SUB_FG = "#AFC4D9"
BODY_BG = "#E9EEF4"
CARD_BG = "#FFFFFF"
CARD_BORDER = "#D3DCE6"
LABEL_FG = "#2C3E50"
HINT_FG = "#64748B"
ENTRY_BG = "#FFFFFF"
ENTRY_READONLY_BG = "#F5F7FA"
ENTRY_BORDER = "#C3CED9"
ENTRY_FOCUS = "#2F6DB5"
PRIMARY_BG = "#1F5C99"
PRIMARY_HOVER = "#17497B"
PRIMARY_DISABLED_BG = "#9DB2C6"
BTN_LIGHT = "#EEF3F8"
BTN_LIGHT_FG = "#1F5C99"
BTN_LIGHT_HOVER = "#E0EBF5"
BTN_LIGHT_BORDER = "#BFD0E0"
BTN_GREEN = "#2E7D5B"
BTN_GREEN_HOVER = "#25664A"
SEP_BG = "#E4EAF1"
FONT = "Microsoft YaHei UI"


def _pem_key_is_encrypted(pem_data: bytes) -> bool:
    """判断 PEM 私钥是否已加密：无需密码即可加载则为未加密。"""
    try:
        serialization.load_pem_private_key(pem_data, password=None)
        return False
    except TypeError:  # Password was not given but private key is encrypted
        return True


class HeaderBar(tk.Canvas):
    """藏蓝渐变标题栏：标题与副标题同行，底部一条强调线。"""

    def __init__(self, master):
        super().__init__(master, height=64, bg=HEADER_START, highlightthickness=0)
        self._title = "PEM → JKS 证书转换工具"
        self._subtitle = "校验证书与私钥匹配 · 检查证书链完整性 · 私钥密码自定义"
        self.bind("<Configure>", lambda e: self._redraw(e.width, e.height))

    def _redraw(self, width, height):
        self.delete("all")
        steps = max(1, width // 6)
        r0, g0, b0 = 0x14, 0x27, 0x3F
        r1, g1, b1 = 0x22, 0x3F, 0x60
        for i in range(steps):
            t = i / max(1, steps - 1)
            color = (f"#{int(r0 + (r1 - r0) * t):02x}"
                     f"{int(g0 + (g1 - g0) * t):02x}"
                     f"{int(b0 + (b1 - b0) * t):02x}")
            self.create_rectangle(
                int(i * width / steps), 0, int((i + 1) * width / steps) + 1, height,
                outline="", fill=color)
        self.create_rectangle(0, height - 3, width, height, outline="", fill=HEADER_LINE)
        self.create_text(24, height // 2 - 1, text=self._title, anchor="w",
                         fill="#FFFFFF", font=(FONT, 16, "bold"))
        self.create_text(width - 24, height // 2 - 1, text=self._subtitle, anchor="e",
                         fill=SUB_FG, font=(FONT, 9))


class Label(tk.Label):
    """标签：提供 text()/setText()/setVisible()，便于界面与测试脚本统一调用。"""

    def text(self):
        return self.cget("text")

    def setText(self, value):
        self.configure(text=value)

    def setVisible(self, visible):
        if visible:
            self.grid()
        else:
            self.grid_remove()


class LineEdit(tk.Entry):
    """输入框：提供 text()/setText()/clear()/setVisible()。"""

    def __init__(self, master, password=False, readonly=False, **kw):
        self.var = tk.StringVar(master)
        super().__init__(
            master, textvariable=self.var,
            show="•" if password else "",
            bg=ENTRY_BG, fg=COLOR_INFO, relief="flat",
            highlightthickness=1, highlightbackground=ENTRY_BORDER,
            highlightcolor=ENTRY_FOCUS, insertbackground=COLOR_INFO,
            readonlybackground=ENTRY_READONLY_BG, font=(FONT, 10), **kw)
        if readonly:
            self.configure(state="readonly")

    def text(self):
        return self.var.get()

    def setText(self, value):
        self.var.set(str(value))

    def clear(self):
        self.var.set("")

    def setVisible(self, visible):
        if visible:
            self.grid()
        else:
            self.grid_remove()


class Button(tk.Button):
    """按钮：提供 isEnabled()/setEnabled()/setVisible() 与悬停变色。"""

    def __init__(self, master, hover_bg=None, **kw):
        self._normal_bg = kw.get("bg")
        self._hover_bg = hover_bg
        kw.setdefault("font", (FONT, 10))
        super().__init__(master, relief="flat", bd=0, cursor="hand2", **kw)
        if hover_bg:
            self.bind("<Enter>", self._on_enter)
            self.bind("<Leave>", self._on_leave)

    def _on_enter(self, _e):
        if self.isEnabled():
            self.configure(bg=self._hover_bg)

    def _on_leave(self, _e):
        if self.isEnabled():
            self.configure(bg=self._normal_bg)

    def isEnabled(self):
        return str(self.cget("state")) != "disabled"

    def setEnabled(self, enabled):
        self.configure(state="normal" if enabled else "disabled")

    def setVisible(self, visible):
        if visible:
            self.grid()
        else:
            self.grid_remove()


class FileRow(tk.Frame):
    """文件选择行：标签 + 只读输入框 + 浏览按钮。"""

    def __init__(self, master, title, file_types, save_mode=False):
        super().__init__(master, bg=CARD_BG)
        self.file_types = file_types
        self.save_mode = save_mode
        Label(self, text=title, bg=CARD_BG, fg=LABEL_FG, font=(FONT, 10),
              width=14, anchor="w").pack(side="left")
        self.edit = LineEdit(self, readonly=True)
        self.edit.pack(side="left", fill="x", expand=True, padx=(6, 8), ipady=4)
        Button(self, text="浏览…", bg=BTN_LIGHT, fg=BTN_LIGHT_FG,
               activebackground=BTN_LIGHT_HOVER, activeforeground=BTN_LIGHT_FG,
               hover_bg=BTN_LIGHT_HOVER, highlightthickness=1,
               highlightbackground=BTN_LIGHT_BORDER, highlightcolor=BTN_LIGHT_BORDER,
               padx=14, pady=3, command=self._browse).pack(side="right")

    def _browse(self):
        if self.save_mode:
            path = filedialog.asksaveasfilename(
                parent=self, title="选择输出路径", filetypes=self.file_types,
                defaultextension=".jks")
        else:
            path = filedialog.askopenfilename(
                parent=self, title="选择文件", filetypes=self.file_types)
        if path:
            self.edit.setText(path)

    def path(self) -> str:
        return self.edit.text().strip()


class MainWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("PEM → JKS 证书转换工具")
        self.geometry("820x620")
        self.minsize(760, 560)
        self.configure(bg=BODY_BG)
        self._status_labels = []
        self._default_alias = ""
        self._keyfile_locked = False
        self._suppress_validate = False
        self._fetched_cas = []        # AIA 自动下载补齐的证书（内存）
        self._fetch_in_progress = False
        self._fetch_ctx = None        # 触发下载时的 (cert_path, key_path, ca_path)
        self._build_ui()
        self._env = check_environment()
        self._env_ok = self._env.java_ok and self._env.python_ok
        self._show_env()

    # ---------- UI 构建 ----------
    def _build_ui(self):
        HeaderBar(self).pack(fill="x")
        card = tk.Frame(self, bg=CARD_BG, highlightbackground=CARD_BORDER,
                        highlightthickness=1)
        card.pack(fill="both", expand=True, padx=20, pady=(12, 16))
        form = tk.Frame(card, bg=CARD_BG)
        form.pack(fill="both", expand=True, padx=16, pady=12)
        form.columnconfigure(0, weight=1)
        self._form = form
        self._row = 0

        self.row_cert = FileRow(form, "证书文件", CERT_TYPES)
        self.row_cert.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        self.row_key = FileRow(form, "私钥文件", KEY_TYPES)
        self.row_key.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        # 加密私钥的文件密码（默认隐藏）
        self._keyfile_row = tk.Frame(form, bg=CARD_BG)
        Label(self._keyfile_row, text="私钥文件密码", bg=CARD_BG, fg=LABEL_FG,
              font=(FONT, 10), width=14, anchor="w").pack(side="left")
        self.keyfile_pass = LineEdit(self._keyfile_row, password=True)
        self.keyfile_pass.pack(side="left", fill="x", expand=True,
                               padx=(6, 8), ipady=4)
        self._keyfile_row.grid(row=self._next_row(), column=0, sticky="ew", pady=3)
        self._keyfile_row.grid_remove()

        self.row_ca = FileRow(form, "CA 链（可选）", CA_TYPES)
        self.row_ca.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        sep = tk.Frame(form, bg=SEP_BG, height=1)
        sep.grid(row=self._next_row(), column=0, sticky="ew", pady=6)

        grid_row = tk.Frame(form, bg=CARD_BG)
        grid_row.grid(row=self._next_row(), column=0, sticky="ew", pady=3)
        grid_row.columnconfigure(0, weight=1)
        grid_row.columnconfigure(1, weight=2)

        left = tk.Frame(grid_row, bg=CARD_BG)
        left.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        Label(left, text="别名 Alias", bg=CARD_BG, fg=LABEL_FG, font=(FONT, 10),
              width=14, anchor="w").pack(side="left")
        self.alias_edit = LineEdit(left)
        self.alias_edit.pack(side="left", fill="x", expand=True, ipady=4)

        self.row_out = FileRow(grid_row, "输出路径", JKS_TYPES, save_mode=True)
        self.row_out.grid(row=0, column=1, sticky="ew")

        store_row, self.store_pass, self.store_pass2 = self._password_row("Keystore 密码")
        store_row.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        key_row, self.key_pass, self.key_pass2 = self._password_row("私钥密码")
        key_row.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        hint = Label(form, bg=CARD_BG, fg=HINT_FG, font=(FONT, 9),
                     text="注：两个密码框依次为「密码」「确认密码」；私钥密码留空则与 Keystore 密码一致"
                          "（密码请使用英文、数字与常见 ASCII 符号）",
                     anchor="w", justify="left")
        hint.grid(row=self._next_row(), column=0, sticky="ew", pady=(0, 2))

        self.env_label = Label(form, bg=CARD_BG, fg=COLOR_OK, font=(FONT, 9),
                               anchor="w", justify="left", wraplength=740)
        self.env_label.grid(row=self._next_row(), column=0, sticky="ew", pady=(4, 0))

        self.status_box = tk.Frame(form, bg=CARD_BG)
        self.status_box.grid(row=self._next_row(), column=0, sticky="ew", pady=(2, 0))

        btn_row = tk.Frame(form, bg=CARD_BG)
        btn_row.grid(row=self._next_row(), column=0, sticky="ew", pady=(10, 0))
        btn_row.columnconfigure(0, weight=2)
        btn_row.columnconfigure(1, weight=1)
        btn_row.columnconfigure(2, weight=1)
        self.btn_generate = Button(
            btn_row, text="校验并生成 JKS", bg=PRIMARY_BG, fg="#FFFFFF",
            activebackground=PRIMARY_HOVER, activeforeground="#FFFFFF",
            hover_bg=PRIMARY_HOVER, font=(FONT, 11, "bold"), pady=8,
            disabledforeground="#EEF3F8", state="disabled",
            command=self._generate)
        self.btn_generate.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.btn_fetch = Button(
            btn_row, text="自动下载缺失证书", bg=BTN_LIGHT, fg=BTN_LIGHT_FG,
            activebackground=BTN_LIGHT_HOVER, activeforeground=BTN_LIGHT_FG,
            hover_bg=BTN_LIGHT_HOVER, highlightthickness=1,
            highlightbackground=BTN_LIGHT_BORDER, highlightcolor=BTN_LIGHT_BORDER,
            font=(FONT, 10), pady=8, command=self._fetch_missing)
        self.btn_fetch.grid(row=0, column=1, sticky="ew", padx=(0, 8))
        self.btn_fetch.grid_remove()
        self.btn_open = Button(
            btn_row, text="打开所在文件夹", bg=BTN_GREEN, fg="#FFFFFF",
            activebackground=BTN_GREEN_HOVER, activeforeground="#FFFFFF",
            hover_bg=BTN_GREEN_HOVER, font=(FONT, 10), pady=8,
            command=self._open_folder)
        self.btn_open.grid(row=0, column=2, sticky="ew")
        self.btn_open.grid_remove()
        self._layout_buttons()

        # 内容变化即触发实时校验
        for w in (self.row_cert.edit, self.row_key.edit,
                  self.row_ca.edit, self.row_out.edit,
                  self.alias_edit, self.store_pass, self.store_pass2,
                  self.key_pass, self.key_pass2, self.keyfile_pass):
            w.var.trace_add("write", self._on_change)

    def _next_row(self) -> int:
        r = self._row
        self._row += 1
        return r

    def _layout_buttons(self):
        """按可见按钮重新分配按钮行跨列，避免隐藏按钮留下空列。"""
        fetch_on = bool(self.btn_fetch.winfo_manager())
        open_on = bool(self.btn_open.winfo_manager())
        if fetch_on and open_on:
            self.btn_generate.grid_configure(column=0, columnspan=1, padx=(0, 8))
            self.btn_fetch.grid_configure(column=1, columnspan=1, padx=(0, 8))
        elif fetch_on:  # 仅 btn_open 隐藏：下载按钮占右侧两列
            self.btn_generate.grid_configure(column=0, columnspan=1, padx=(0, 8))
            self.btn_fetch.grid_configure(column=1, columnspan=2, padx=0)
        elif open_on:  # 仅 btn_fetch 隐藏：生成按钮跨前两列
            self.btn_generate.grid_configure(column=0, columnspan=2, padx=(0, 8))
            self.btn_open.grid_configure(column=2, columnspan=1)
        else:  # 只有生成按钮：占满整行
            self.btn_generate.grid_configure(column=0, columnspan=3, padx=0)

    def _set_keyfile_visible(self, visible):
        """显示/隐藏「私钥文件密码」整行（标签 + 输入框）。"""
        if visible:
            self._keyfile_row.grid()
        else:
            self._keyfile_row.grid_remove()

    def _password_row(self, label_text):
        row = tk.Frame(self._form, bg=CARD_BG)
        row.columnconfigure(1, weight=1)
        row.columnconfigure(2, weight=1)
        Label(row, text=label_text, bg=CARD_BG, fg=LABEL_FG, font=(FONT, 10),
              width=14, anchor="w").grid(row=0, column=0, sticky="w")
        p1 = LineEdit(row, password=True)
        p1.grid(row=0, column=1, sticky="ew", padx=(0, 8), ipady=4)
        p2 = LineEdit(row, password=True)
        p2.grid(row=0, column=2, sticky="ew", ipady=4)
        return row, p1, p2

    def _on_change(self, *_):
        if not self._suppress_validate:
            self._validate()

    def _show_env(self):
        """常驻显示环境检查结果：满足绿字，不满足红字。"""
        e = self._env
        if self._env_ok:
            self.env_label.setText(
                f"环境检查：Java {e.java_version} ✓ · Python {e.python_version} ✓")
            self.env_label.configure(fg=COLOR_OK)
        else:
            self.env_label.setText("环境检查：" + "；".join(e.errors))
            self.env_label.configure(fg=COLOR_ERR)

    # ---------- 校验 ----------
    def _read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def _clear_status(self):
        for lab in self._status_labels:
            lab.destroy()
        self._status_labels.clear()

    def _add_status(self, text, color):
        lab = Label(self.status_box, bg=CARD_BG, fg=color, font=(FONT, 10),
                    text=text, anchor="w", justify="left", wraplength=740)
        lab.pack(anchor="w", fill="x")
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
        ctx = (cert_path, key_path, ca_path)
        if ctx != self._fetch_ctx:
            # 输入文件变化：清空上一次自动下载的证书
            self._fetch_ctx = ctx
            self._fetched_cas = []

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
                self._set_keyfile_visible(encrypted)
                if not encrypted and self.keyfile_pass.text():
                    # 切换为未加密私钥时清空残留旧密码（期间抑制校验回调重入）
                    self._suppress_validate = True
                    try:
                        self.keyfile_pass.setText("")
                    finally:
                        self._suppress_validate = False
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
                    self._set_keyfile_visible(True)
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

        chain_incomplete = False
        if leaf is not None:
            full_pool = list(ca_pool) + list(self._fetched_cas)
            if full_pool:
                # 有 CA 才做链检查（可能阻断生成）
                cr = check_chain(leaf, full_pool)
                errors.extend(cr.errors)
                warnings.extend(cr.warnings)
                if not cr.errors and not cr.warnings:
                    self._add_status(
                        f"证书链完整（叶子 → 中间 CA → 根，共 {len(cr.chain)} 级）✓", COLOR_OK)
                chain_incomplete = bool(cr.errors or cr.warnings)
            elif leaf.subject == leaf.issuer:
                self._add_status("证书链完整（自签名证书）✓", COLOR_OK)
            else:
                # 仅叶子证书且未提供 CA：不阻断生成，提示可补充 CA 链或自动下载
                warnings.append(
                    "未提供 CA 链（可选）：当前仅含叶子证书，如需完整证书链请选择 "
                    "CA 链文件或点击「自动下载缺失证书」")
                chain_incomplete = True

        # 密码检查
        storepass = self.store_pass.text()
        keypass = self.key_pass.text()
        if storepass and storepass != self.store_pass2.text():
            errors.append("Keystore 密码与确认密码不一致")
        if keypass and keypass != self.key_pass2.text():
            errors.append("私钥密码与确认密码不一致")

        # 链不完整时显示「自动下载缺失证书」按钮；下载进行中保持可见且禁用
        if self._fetch_in_progress:
            self.btn_fetch.setVisible(True)
        else:
            self.btn_fetch.setVisible(bool(leaf is not None and chain_incomplete))
        self._layout_buttons()

        for w in warnings:
            self._add_status(w, COLOR_WARN)
        for e in errors:
            self._add_status(e, COLOR_ERR)
        for c in self._fetched_cas:
            self._add_status(f"已自动下载补齐：{c.subject.rfc4514_string()}", COLOR_OK)

        ready = bool(cert_pem and key_pem and not errors
                     and bool(storepass) and storepass == self.store_pass2.text()
                     and (not keypass or keypass == self.key_pass2.text())
                     and (not self._keyfile_locked or bool(self.keyfile_pass.text()))
                     and self._env_ok)
        self.btn_generate.setEnabled(ready)

    # ---------- 自动下载缺失证书 ----------
    def _fetch_missing(self):
        cert_path = self.row_cert.path()
        if not cert_path or self._fetch_in_progress:
            return
        try:
            certs = load_certificates(self._read(cert_path))
        except (ValueError, OSError) as e:
            self._add_status(f"无法启动自动下载：{e}", COLOR_ERR)
            return
        leaf = certs[0]
        pool = list(certs[1:])
        if self.row_ca.path():
            try:
                pool.extend(load_certificates(self._read(self.row_ca.path())))
            except (ValueError, OSError):
                pass
        pool.extend(self._fetched_cas)
        ctx = self._fetch_ctx  # 捕获启动时的输入上下文，用于丢弃迟到结果
        self._fetch_in_progress = True
        self.btn_fetch.setEnabled(False)
        self.btn_fetch.configure(text="正在下载…")
        self.update_idletasks()

        def worker():
            try:
                res = complete_chain(leaf, pool)
            except Exception as e:  # 兜底，保证回到主线程
                from src.chain_fetch import FetchResult
                res = FetchResult(errors=[f"自动下载异常：{e}"])
            try:
                self.after(0, lambda: self._fetch_done(res, ctx))
            except (tk.TclError, RuntimeError):
                pass  # 窗口已销毁：忽略

        threading.Thread(target=worker, daemon=True).start()

    def _reset_fetch_button(self):
        self.btn_fetch.configure(text="自动下载缺失证书")
        self.btn_fetch.setEnabled(True)

    def _fetch_done(self, res, ctx):
        self._fetch_in_progress = False
        if ctx != self._fetch_ctx:
            # 下载期间输入文件已切换：丢弃旧上下文的迟到结果，仅恢复按钮并按当前输入重算显隐
            self._reset_fetch_button()
            self._validate()
            return
        self._reset_fetch_button()
        if res.added:
            self._fetched_cas.extend(res.added)
        self._validate()
        # 把下载过程消息追加到状态区（_validate 会重建状态区，故在其后追加）
        for m in res.messages:
            self._add_status(m, COLOR_OK)
        for e in res.errors:
            self._add_status(e, COLOR_ERR)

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
            for c in self._fetched_cas:
                ca_pem += c.public_bytes(serialization.Encoding.PEM)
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
        self._layout_buttons()

    def _open_folder(self):
        os.startfile(self._open_path)


def main():
    win = MainWindow()
    win.mainloop()


if __name__ == "__main__":
    main()
