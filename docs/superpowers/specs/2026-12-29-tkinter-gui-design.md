# 改用 Tkinter 重做界面（修复 Win10 1607 客户机无法启动）设计

日期：2026年12月29日
状态：已确认（用户选择）

## 根因

客户机为 Windows 10 1607（`10.0.14393`），系统不含 `icuuc.dll`（该 DLL 自 Windows 10 1703 起才内置）。
PySide6 6.12.1 附带的 Qt 6 库依赖系统 `icuuc.dll`（`Qt6Core.dll` 静态导入 `icuuc.dll`），导致
`from PySide6.QtWidgets import ...` 报 `ImportError: DLL load failed while importing QtWidgets`。
Qt 6 官方仅支持 Windows 10 1809+，无法在 1607 上运行。

## 方案（用户选定）

**改用 Python 标准库 Tkinter 重写界面**，零第三方 GUI 依赖。Tkinter 随 Python 自带、Tcl/Tk 8.6 支持
Windows 7/8/10 全部版本（不依赖 `icuuc.dll`）。便携包内置 Python 3.11 embeddable 中补上
Tcl/Tk 运行文件（本机 Python 3.11 安装目录的 `DLLs/_tkinter.pyd`、`tcl86t.dll`、`tk86t.dll`、
`tcl/` 目录、`Lib/tkinter/`），并移除 PySide6/shiboken6 依赖。

## 界面与行为（保持原有功能不变）

- 窗口 760x560，深蓝背景 `#0B1F3A` + 白色卡片（浅蓝边框 `#38BDF8`）+ 蓝色主按钮/浅蓝浏览按钮，
  延续蓝白科技感。
- 所有字段与行为与 PySide6 版一致：
  - 证书文件、私钥文件、CA 链（可选）、别名、输出路径
  - Keystore 密码 + 确认；私钥密码 + 确认（留空同 Keystore）
  - 加密私钥时内联显示「私钥文件密码」输入框（用 `grid`/`grid_remove` 控制显隐）
  - 环境检查结果常驻显示（满足绿字 / 不满足红字，不满足时「生成」按钮禁用）
  - 实时校验（`StringVar.trace_add("write")` 触发 `_validate`，程序化清空时用 `_suppress_validate` 防重入）
  - 状态区中文彩色提示；生成成功后显示路径并出现「打开所在文件夹」按钮
  - `os.startfile` 打开文件夹（仅 Windows）
- 对外测试/验证用 API 保持相似形态：`Label.text()/setText()`、`LineEdit.text()/setText()/setVisible()`、
  `Button.isEnabled()/setEnabled()/setVisible()`、`FileRow.edit.path()`、`MainWindow.env_label/_status_labels/btn_generate/btn_open/_env_ok/_validate/_generate`。
- 删除 `src/styles.py`（QSS 不再使用）。

## 打包改动

- `packaging/build_portable.py`：
  - `PACKAGES` 移除 PySide6-Essentials、shiboken6，保留 cryptography==48.0.0、cffi==2.0.0、pycparser==3.0
  - `_extract_wheels` 只解压 `PACKAGES` 指定版本的 wheel（避免缓存里旧的 PySide6 wheel 被解压进去）
  - `_download_wheels` 缓存命中判断带上版本号
  - 新增 `_copy_tk(py_dir)`：从构建机 Python 安装目录（`sys.base_prefix`）复制
    `DLLs/_tkinter.pyd`、`DLLs/tcl86t.dll`、`DLLs/tk86t.dll` 到 `python/` 根，`tcl/` → `python/tcl`，
    `Lib/tkinter/` → `python/Lib/tkinter`（忽略 `__pycache__`）
  - `python311._pth` 内容增加 `Lib`（`python311.zip / . / .. / Lib / Lib\site-packages`）
- `packaging/verify_portable.py`：DRIVER 去掉 QApplication/QSS，`MainWindow()` 后 `withdraw()`，
  其余断言保持不变（环境栏、按钮可用、JKS 存在、keytool 复核）
- `packaging/THIRD_PARTY_LICENSES.txt`：删除 Qt/PySide6 LGPL 段，改为 Tcl/Tk 8.6 许可段
  （BSD 风格，全文取自本机 `tcl/tk8.6/license.terms`），Python/cryptography/cffi/pycparser 段保留
- `requirements.txt`：移除 `PySide6>=6.6`，保留 cryptography、pytest
- `README.md`：依赖与第三方许可说明同步更新（Tcl/Tk 代替 Qt/PySide6）
- 清理 `packaging/cache/wheels/` 中的 PySide6/shiboken6 wheel，重新构建 `dist/pem2jks-portable.zip`，
  并用 `verify_portable.py` 在 Java 8 与默认 Java 双环境下验证通过；zip 内不得含 PySide6 / icuuc 依赖。

## 测试

- `tests/test_gui_flow.py` 改为 Tkinter：移除 Qt 依赖，窗口测试后 `destroy()`；4 个用例语义不变
- 全量回归 `python -m pytest tests -v`（33 个）
- 便携包验证 `python packaging/verify_portable.py` 双场景通过
- 检查 zip：不含 PySide6/shiboken6，包含 python/tcl、python/Lib/tkinter、_tkinter.pyd、tcl86t.dll、tk86t.dll
