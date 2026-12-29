# 改用 Tkinter 重做界面 实现计划

> **For agentic workers:** 按任务顺序执行，TDD 与验证证据写进报告。设计见 `docs/superpowers/specs/2026-12-29-tkinter-gui-design.md`。

**Goal:** 把 PySide6 界面换成 Python 标准库 Tkinter（零第三方 GUI 依赖），修复 Win10 1607 客户机 `QtWidgets` DLL 加载失败，并重打便携包。

**Tech Stack:** Python 3.11 stdlib tkinter（Tcl/Tk 8.6）+ cryptography + keytool。

## Global Constraints

- 工作目录 `D:\202611\pem2jks`，当前分支 `fix/tkinter-gui`（已创建）。
- Bash 环境可能缺少 git/python/tcl 工具：每次 Bash 开头加 `export PATH="/d/Git/cmd:/usr/bin:/bin:/usr/local/bin:$PATH";`；Python 用完整路径 `/c/Users/Lenovo/AppData/Local/Programs/Python/Python311/python.exe`。
- 面向用户文案全中文；代码注释中文；测试命令 `python -m pytest tests -v`（用完整路径 python）。
- Tk/Tcl 拷贝源目录：`C:\Users\Lenovo\AppData\Local\Programs\Python\Python311`（`DLLs/_tkinter.pyd`、`DLLs/tcl86t.dll`、`DLLs/tk86t.dll`、`tcl/`、`Lib/tkinter/`）。
- 构建产物 `build/`、`dist/`、`packaging/cache/`、`.superpowers/` 不入库。

---

### Task 1: 用 Tkinter 重写 `src/main.py`，删除 `src/styles.py`，重写 `tests/test_gui_flow.py`

**Files:**
- 改写: `src/main.py`
- 删除: `src/styles.py`
- 改写: `tests/test_gui_flow.py`

**Interfaces（界面/测试/验证脚本统一沿用）:**
- `Label.text()`, `Label.setText(s)`, `Label.setVisible(bool)`
- `LineEdit.var`（StringVar）、`text()`, `setText(s)`, `clear()`, `setVisible(bool)`
- `Button.isEnabled()`, `setEnabled(bool)`, `setVisible(bool)`
- `FileRow(master, title, file_types, save_mode=False)`，属性 `.edit`（LineEdit），方法 `.path()`
- `MainWindow(tk.Tk)`：`row_cert/row_key/row_ca/row_out`（FileRow）、`alias_edit`、`store_pass`、`store_pass2`、`key_pass`、`key_pass2`、`keyfile_pass`（LineEdit）、`env_label`（Label）、`status_box`（tk.Frame）、`_status_labels`（list[Label]）、`btn_generate`、`btn_open`（Button）、`_env_ok`、`_validate()`、`_generate()`、`_open_folder()`
- `main()` 启动 `MainWindow().mainloop()`

- [ ] **Step 1: 写入新的 `src/main.py`（完整代码）**

```python
"""PEM → JKS 证书转换工具 主界面（Tkinter，Python 标准库，无第三方 GUI 依赖）。"""
import os
import tkinter as tk
from tkinter import filedialog

from cryptography.hazmat.primitives import serialization

from src.env_check import check_environment
from src.jks_builder import JksBuildError, build_jks
from src.pem_parser import (
    cert_display, check_chain, key_matches_cert, load_certificates, load_private_key)

CERT_TYPES = [("证书文件", "*.pem *.crt *.cer"), ("所有文件", "*.*")]
KEY_TYPES = [("私钥文件", "*.pem *.key"), ("所有文件", "*.*")]
CA_TYPES = [("CA 链文件", "*.pem"), ("所有文件", "*.*")]
JKS_TYPES = [("JKS Keystore", "*.jks")]

COLOR_OK = "#15803D"
COLOR_WARN = "#B45309"
COLOR_ERR = "#B91C1C"
COLOR_INFO = "#0F172A"

# 蓝白科技感配色
BG_DEEP = "#0B1F3A"
CARD_BG = "#FFFFFF"
ACCENT = "#38BDF8"
BLUE = "#2563EB"
BLUE_HOVER = "#1D4ED8"
ENTRY_BG = "#F1F5F9"
ENTRY_BORDER = "#CBD5E1"
BTN_LIGHT = "#E0F2FE"
BTN_LIGHT_FG = "#0369A1"
BTN_LIGHT_HOVER = "#BAE6FD"
BTN_GREEN = "#10B981"
BTN_GREEN_HOVER = "#059669"
FONT = "Microsoft YaHei UI"


def _pem_key_is_encrypted(pem_data: bytes) -> bool:
    """判断 PEM 私钥是否已加密：无需密码即可加载则为未加密。"""
    try:
        serialization.load_pem_private_key(pem_data, password=None)
        return False
    except TypeError:  # Password was not given but private key is encrypted
        return True


class HeaderBar(tk.Canvas):
    """深蓝渐变标题栏：标题与副标题同行。"""

    def __init__(self, master):
        super().__init__(master, height=56, bg=BG_DEEP, highlightthickness=0)
        self._title = "PEM → JKS 证书转换工具"
        self._subtitle = "校验证书与私钥匹配 · 检查证书链完整性 · 私钥密码自定义"
        self.bind("<Configure>", lambda e: self._redraw(e.width, e.height))

    def _redraw(self, width, height):
        self.delete("all")
        steps = max(1, width // 6)
        r0, g0, b0 = 0x0B, 0x1F, 0x3A
        r1, g1, b1 = 0x12, 0x3E, 0x6B
        for i in range(steps):
            t = i / max(1, steps - 1)
            color = (f"#{int(r0 + (r1 - r0) * t):02x}"
                     f"{int(g0 + (g1 - g0) * t):02x}"
                     f"{int(b0 + (b1 - b0) * t):02x}")
            self.create_rectangle(
                int(i * width / steps), 0, int((i + 1) * width / steps) + 1, height,
                outline="", fill=color)
        self.create_text(22, height // 2, text=self._title, anchor="w",
                         fill="#FFFFFF", font=(FONT, 15, "bold"))
        self.create_text(width - 22, height // 2, text=self._subtitle, anchor="e",
                         fill="#7DD3FC", font=(FONT, 9))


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
            show="*" if password else "",
            bg=ENTRY_BG, fg=COLOR_INFO, relief="flat",
            highlightthickness=1, highlightbackground=ENTRY_BORDER,
            highlightcolor=ACCENT, insertbackground=COLOR_INFO,
            readonlybackground=ENTRY_BG, font=(FONT, 9), **kw)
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
        super().__init__(master, relief="flat", bd=0, cursor="hand2",
                         font=(FONT, 9), **kw)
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
        Label(self, text=title, bg=CARD_BG, fg=BLUE, font=(FONT, 9, "bold"),
              width=12, anchor="w").pack(side="left")
        self.edit = LineEdit(self, readonly=True)
        self.edit.pack(side="left", fill="x", expand=True, padx=(6, 8), ipady=3)
        Button(self, text="浏览…", bg=BTN_LIGHT, fg=BTN_LIGHT_FG,
               activebackground=BTN_LIGHT_HOVER, activeforeground=BTN_LIGHT_FG,
               hover_bg=BTN_LIGHT_HOVER, padx=12, pady=1,
               command=self._browse).pack(side="right")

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
        self.geometry("780x560")
        self.minsize(700, 480)
        self.configure(bg=BG_DEEP)
        self._status_labels = []
        self._default_alias = ""
        self._keyfile_locked = False
        self._suppress_validate = False
        self._build_ui()
        self._env = check_environment()
        self._env_ok = self._env.java_ok and self._env.python_ok
        self._show_env()

    # ---------- UI 构建 ----------
    def _build_ui(self):
        HeaderBar(self).pack(fill="x")
        card = tk.Frame(self, bg=CARD_BG, highlightbackground=ACCENT,
                        highlightthickness=1)
        card.pack(fill="both", expand=True, padx=22, pady=(10, 14))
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
        self.keyfile_pass = LineEdit(form, password=True)
        self.keyfile_pass.grid(row=self._next_row(), column=0, sticky="ew", pady=3)
        self.keyfile_pass.grid_remove()

        self.row_ca = FileRow(form, "CA 链（可选）", CA_TYPES)
        self.row_ca.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        sep = tk.Frame(form, bg="#DBEAFE", height=1)
        sep.grid(row=self._next_row(), column=0, sticky="ew", pady=4)

        grid_row = tk.Frame(form, bg=CARD_BG)
        grid_row.grid(row=self._next_row(), column=0, sticky="ew", pady=3)
        grid_row.columnconfigure(0, weight=1)
        grid_row.columnconfigure(1, weight=2)

        left = tk.Frame(grid_row, bg=CARD_BG)
        left.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        Label(left, text="别名 Alias", bg=CARD_BG, fg=BLUE, font=(FONT, 9, "bold"),
              width=12, anchor="w").pack(side="left")
        self.alias_edit = LineEdit(left)
        self.alias_edit.pack(side="left", fill="x", expand=True, ipady=3)

        self.row_out = FileRow(grid_row, "输出路径", JKS_TYPES, save_mode=True)
        self.row_out.grid(row=0, column=1, sticky="ew")

        store_row, self.store_pass, self.store_pass2 = self._password_row("Keystore 密码")
        store_row.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        key_row, self.key_pass, self.key_pass2 = self._password_row(
            "私钥密码（留空同 Keystore）")
        key_row.grid(row=self._next_row(), column=0, sticky="ew", pady=3)

        self.env_label = Label(form, bg=CARD_BG, fg=COLOR_OK, font=(FONT, 8),
                               anchor="w", justify="left", wraplength=700)
        self.env_label.grid(row=self._next_row(), column=0, sticky="ew", pady=(4, 0))

        self.status_box = tk.Frame(form, bg=CARD_BG)
        self.status_box.grid(row=self._next_row(), column=0, sticky="ew", pady=(2, 0))

        btn_row = tk.Frame(form, bg=CARD_BG)
        btn_row.grid(row=self._next_row(), column=0, sticky="ew", pady=(8, 0))
        btn_row.columnconfigure(0, weight=2)
        btn_row.columnconfigure(1, weight=1)
        self.btn_generate = Button(
            btn_row, text="校验并生成 JKS", bg=BLUE, fg="#FFFFFF",
            activebackground=BLUE_HOVER, activeforeground="#FFFFFF",
            hover_bg=BLUE_HOVER, font=(FONT, 11, "bold"), pady=6,
            disabledforeground="#E2E8F0", state="disabled",
            command=self._generate)
        self.btn_generate.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.btn_open = Button(
            btn_row, text="打开所在文件夹", bg=BTN_GREEN, fg="#FFFFFF",
            activebackground=BTN_GREEN_HOVER, activeforeground="#FFFFFF",
            hover_bg=BTN_GREEN_HOVER, pady=6, command=self._open_folder)
        self.btn_open.grid(row=0, column=1, sticky="ew")
        self.btn_open.grid_remove()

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

    def _password_row(self, label_text):
        row = tk.Frame(self._form, bg=CARD_BG)
        row.columnconfigure(1, weight=1)
        row.columnconfigure(2, weight=1)
        Label(row, text=label_text, bg=CARD_BG, fg=BLUE, font=(FONT, 9, "bold"),
              width=24, anchor="w").grid(row=0, column=0, sticky="w")
        p1 = LineEdit(row, password=True)
        p1.grid(row=0, column=1, sticky="ew", padx=(0, 8), ipady=3)
        p2 = LineEdit(row, password=True)
        p2.grid(row=0, column=2, sticky="ew", ipady=3)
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
        lab = Label(self.status_box, bg=CARD_BG, fg=color, font=(FONT, 9),
                    text=text, anchor="w", justify="left", wraplength=700)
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
                    # 切换为未加密私钥时清空残留旧密码（期间抑制校验回调重入）
                    self._suppress_validate = True
                    self.keyfile_pass.setText("")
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
    win = MainWindow()
    win.mainloop()


if __name__ == "__main__":
    main()
```

- [ ] **Step 2: 删除 `src/styles.py`**

```bash
git rm src/styles.py
```

- [ ] **Step 3: 重写 `tests/test_gui_flow.py`（完整代码）**

```python
"""GUI 层流程测试：Tkinter 界面驱动（证书链校验、生成、环境检查）。"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))

from conftest import _cert_pem, _key_pem, _make_cert

from src.env_check import EnvInfo
from src.main import MainWindow


def _new_window():
    w = MainWindow()
    w.withdraw()
    return w


def _set_path(row_edit, path):
    row_edit.setText(str(path))


def test_fullchain_in_cert_file_validates_and_generates(tmp_path):
    """证书 PEM 内含 叶子+中间+根：解析 CA、链路完整、生成 JKS 证书链长 3。"""
    root_cert, root_key = _make_cert("GUI Root CA")
    int_cert, int_key = _make_cert("GUI Intermediate CA", root_cert, root_key)
    leaf_cert, leaf_key = _make_cert("gui.example.com", int_cert, int_key, ca=False)

    cert = tmp_path / "cert.pem"
    cert.write_bytes(_cert_pem(leaf_cert) + _cert_pem(int_cert) + _cert_pem(root_cert))
    key = tmp_path / "key.pem"
    key.write_bytes(_key_pem(leaf_key))
    out = tmp_path / "out.jks"

    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert)
        _set_path(w.row_key.edit, key)
        _set_path(w.row_out.edit, out)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")

        texts = [l.text() for l in w._status_labels]
        assert any("CA 证书，已解析" in t for t in texts)
        assert any("证书链完整" in t for t in texts)
        assert w.btn_generate.isEnabled()

        w._generate()
        assert out.exists()
    finally:
        w.destroy()

    listing = subprocess.run(
        ["keytool", "-list", "-v", "-keystore", str(out), "-storepass", "storepass1"],
        capture_output=True, timeout=60)
    text = (listing.stdout.decode("gbk", errors="replace")
            + listing.stdout.decode("utf-8", errors="replace"))
    assert re.search(r"chain length:\s*3|证书链长度:\s*3", text), text[:500]


def test_broken_chain_in_cert_file_blocks(chain_pems, tmp_path):
    """证书 PEM 内含不配套的中间 CA（同 CN 不同密钥）：断链红字、按钮禁用。"""
    cert = tmp_path / "cert.pem"
    cert.write_bytes(chain_pems["leaf_pem"] + chain_pems["other_int_pem"])
    key = tmp_path / "key.pem"
    key.write_bytes(chain_pems["leaf_key_pem"])

    w = _new_window()
    try:
        _set_path(w.row_cert.edit, cert)
        _set_path(w.row_key.edit, key)
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")

        texts = [l.text() for l in w._status_labels]
        assert any(("断链" in t or "不配套" in t) and "签名校验失败" in t for t in texts), texts
        assert not w.btn_generate.isEnabled()
    finally:
        w.destroy()


# ---- 环境检查 GUI 集成 ----
def test_env_ok_displayed(monkeypatch):
    monkeypatch.setattr("src.main.check_environment", lambda: EnvInfo(
        java_ok=True, java_version="1.8.0_332", keytool_path="keytool",
        python_ok=True, python_version="3.11.5"))
    w = _new_window()
    try:
        assert "环境检查" in w.env_label.text()
        assert "Java 1.8.0_332" in w.env_label.text()
        assert "✓" in w.env_label.text()
        assert w._env_ok
    finally:
        w.destroy()


def test_env_failure_blocks_generate(chain_pems, monkeypatch, tmp_path):
    monkeypatch.setattr("src.main.check_environment", lambda: EnvInfo(
        java_ok=False, java_version="", keytool_path="",
        python_ok=True, python_version="3.11.5",
        errors=["未找到 keytool：请安装 Java 8 及以上版本并加入 PATH"]))
    w = _new_window()
    try:
        assert "未找到 keytool" in w.env_label.text()
        assert not w._env_ok
        cert = tmp_path / "cert.pem"
        cert.write_bytes(chain_pems["leaf_pem"])
        key = tmp_path / "key.pem"
        key.write_bytes(chain_pems["leaf_key_pem"])
        w.row_cert.edit.setText(str(cert))
        w.row_key.edit.setText(str(key))
        w.store_pass.setText("storepass1")
        w.store_pass2.setText("storepass1")
        assert not w.btn_generate.isEnabled()
    finally:
        w.destroy()
```

- [ ] **Step 4: 运行 `tests/test_gui_flow.py`**

Run: `<python> -m pytest tests/test_gui_flow.py -v`
Expected: 4 passed

- [ ] **Step 5: 运行全量测试**

Run: `<python> -m pytest tests -q`
Expected: 33 passed（times out at 120s default may need timeout 300000ms）

- [ ] **Step 6: 手动验证导入与编码**

Run: `<python> -c "from src import main; print('ok')"` → ok
Run: 确认代码中无 `PySide6` / `QSS` 引用：`grep -rn "PySide6\|QSS" src tests` → 无结果（tests 除外）

- [ ] **Step 7: Commit**

```bash
git add -A && git commit -m "refactor: 界面改用 Tkinter（零第三方 GUI 依赖），修复 Win10 1607 Qt DLL 加载失败"
```

---

### Task 2: 更新便携包构建/验证、许可与文档，重建并验证

**Files:**
- Modify: `packaging/build_portable.py`
- Modify: `packaging/verify_portable.py`
- Modify: `packaging/README.txt`（如无 Qt 字样可不动）
- Modify: `packaging/THIRD_PARTY_LICENSES.txt`
- Modify: `requirements.txt`、`README.md`

- [ ] **Step 1: `packaging/build_portable.py`**

改动点：
1. `PACKAGES` 改为：
```python
PACKAGES = [
    "cryptography==48.0.0",
    "cffi==2.0.0",
    "pycparser==3.0",
]
```
2. `_download_wheels` 的缓存判断带版本：
```python
        prefix = pkg.split("==")[0].lower().replace("-", "_") + "-" + pkg.split("==")[1]
        if any(f.startswith(prefix) for f in existing):
            continue
```
3. `_extract_wheels` 只解压 PACKAGES 指定的 wheel：
```python
def _extract_wheels(dst: str) -> None:
    os.makedirs(dst, exist_ok=True)
    for pkg in PACKAGES:
        name, ver = pkg.split("==")
        prefix = name.lower().replace("-", "_") + "-" + ver
        matched = [f for f in os.listdir(WHEEL_DIR)
                   if f.lower().startswith(prefix) and f.endswith(".whl")]
        if not matched:
            raise FileNotFoundError(f"缓存中未找到 {pkg} 的 wheel：{WHEEL_DIR}")
        with zipfile.ZipFile(os.path.join(WHEEL_DIR, matched[0])) as z:
            z.extractall(dst)
```
4. 新增 `_copy_tk(py_dir)`：
```python
def _copy_tk(py_dir: str) -> None:
    """从构建机 Python 安装目录拷贝 Tkinter/Tcl/Tk 运行文件到 embeddable。"""
    base = sys.base_prefix
    dlls = os.path.join(base, "DLLs")
    for fn in ("_tkinter.pyd", "tcl86t.dll", "tk86t.dll"):
        src = os.path.join(dlls, fn)
        if not os.path.exists(src):
            raise FileNotFoundError(f"未找到 {src}：构建机需为完整 Python 安装（含 Tcl/Tk）")
        shutil.copy2(src, os.path.join(py_dir, fn))
    shutil.copytree(os.path.join(base, "tcl"), os.path.join(py_dir, "tcl"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(os.path.join(base, "Lib", "tkinter"),
                    os.path.join(py_dir, "Lib", "tkinter"),
                    ignore=shutil.ignore_patterns("__pycache__"))
```
5. `_pth` 写入内容改为 `"python311.zip\n.\n..\nLib\nLib\\site-packages\n"`（新增 `Lib`）。
6. `main()` 中在 embeddable 解压之后调用 `_copy_tk(py_dir)`。

- [ ] **Step 2: `packaging/verify_portable.py`**

DRIVER 改为：
```python
DRIVER = r'''
import json, os, sys
from src.main import MainWindow
w = MainWindow()
w.withdraw()
cert, key, out = sys.argv[1], sys.argv[2], sys.argv[3]
w.row_cert.edit.setText(cert)
w.row_key.edit.setText(key)
w.row_out.edit.setText(out)
w.store_pass.setText("storepass1")
w.store_pass2.setText("storepass1")
res = {"env_text": w.env_label.text(), "env_ok": w._env_ok,
       "enabled": w.btn_generate.isEnabled()}
w._generate()
res["status"] = [l.text() for l in w._status_labels]
res["jks"] = os.path.exists(out)
print("RESULT:" + json.dumps(res, ensure_ascii=True))
w.destroy()
'''
```
并删除 `env["QT_QPA_PLATFORM"] = "offscreen"` 这一行。

- [ ] **Step 3: `packaging/THIRD_PARTY_LICENSES.txt`**

重写为：
- 标题行保留；
- 一、Tcl/Tk 8.6（BSD 风格许可）：组件 `tcl86t.dll`、`tk86t.dll`、`tcl/`、`Lib/tkinter/`；版权行与许可全文从 `C:\Users\Lenovo\AppData\Local\Programs\Python\Python311\tcl\tk8.6\license.terms` 完整粘贴（40 行全文）；
- 二、三、四、五段（Python 3.11 / cryptography 48.0.0 / cffi 2.0.0 / pycparser 3.0）保持现有文本不变；
- 删除原 Qt/PySide6 LGPL/GPL 全部段落。

- [ ] **Step 4: `requirements.txt`**

```
cryptography>=42
pytest>=8
```

- [ ] **Step 5: `README.md`**

- 「依赖」一节：Python 3.11+（需带 Tkinter，Windows 官方 Python 默认自带）+ `pip install -r requirements.txt`；Java JDK。
- 打包章节末句改为「便携包根目录含 `THIRD_PARTY_LICENSES.txt`（Tcl/Tk 及 Python 等第三方许可）」。
- 其余不变。

- [ ] **Step 6: 清理旧的 PySide6 wheel 缓存并重建便携包**

```bash
rm -f packaging/cache/wheels/pyside6_essentials-*.whl packaging/cache/wheels/shiboken6-*.whl
<python> packaging/build_portable.py
```
Expected: 输出 `完成：...dist\pem2jks-portable.zip（约 25-35 MB）`

- [ ] **Step 7: 检查 zip 内容与依赖**

Run:
```bash
<python> -c "
import zipfile
z = zipfile.ZipFile('dist/pem2jks-portable.zip')
n = z.namelist()
print('entries', len(n))
print('PySide6?', any('PySide6' in x or 'shiboken' in x for x in n))
print('tkinter?', any(x.endswith('python/Lib/tkinter/__init__.py') for x in n))
print('tcl?', any('/python/tcl/tcl8.6/' in x for x in n))
print('tk dlls?', all(any(x.endswith(f) for x in n) for f in ('_tkinter.pyd','tcl86t.dll','tk86t.dll','tcl/tk8.6/init.tcl')))
"
```
Expected: PySide6? False；其余 True

- [ ] **Step 8: 运行便携包验证**

Run: `<python> packaging/verify_portable.py`（timeout 600000ms）
Expected: `[java8]` 与 `[default]` 两个场景 环境栏含 ✓、`按钮可用=True JKS存在=True`、keytool 复核 rc=0，最终 `验证结果: 全部通过`，退出码 0。

- [ ] **Step 9: 回归测试并 commit**

Run: `<python> -m pytest tests -q` → 33 passed
```bash
git add -A && git commit -m "build: 便携包改用 Tkinter（内置 Tcl/Tk），移除 PySide6 依赖并更新许可与说明"
```

---

### Task 3: 最终审查（opus 全分支 review）

- 审查范围：`fix/tkinter-gui` 分支相对 main 的全部提交
- 重点：功能回归、Tkinter 线程/事件正确性、便携包在 Java 8/17 下验证、zip 无 PySide6/icuuc 依赖、文档与许可一致
- 修复波次最多 1 次，然后收尾合并
```
