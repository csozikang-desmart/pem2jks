# PEM → JKS 客户交付便携包 设计文档

日期：2026年12月28日
状态：已确认（用户批准）

## 目标

把 pem2jks 工具打包成客户可直接运行的便携包：内置 Python 3.11 运行时与全部依赖库，无需客户安装 Python；客户机只需 Java 8 及以上（keytool）。启动时在界面内检查 Java 8 与 Python 3 版本并展示结果。

## 关键发现（已实测）

- cryptography 48 默认 PKCS12 加密（PBES2）Java 8 的 keytool 读不了（报 `keystore password was incorrect`）
- 改用 legacy PBESv1：`PBES.PBESv1SHA1And3KeyTripleDESCBC` + `HMAC-SHA1`（`PrivateFormat.PKCS12.encryption_builder()`），**Java 8 与 Java 17 的 keytool 都能转换成功**（本机 Java 8u332 实测）
- 本机有 Java 8（`C:\Program Files\ojdkbuild\java-1.8.0-openjdk-1.8.0.332-1\bin\keytool.exe`）与 Java 17，可实测双版本
- `keytool -J-version` 可探测版本：Java 8 输出 `openjdk version "1.8.0_332"`，Java 17 输出 `openjdk version "17.0.20"`

## 1. Java 8 兼容修复

- `src/jks_builder.py`：PKCS12 统一用 legacy PBESv1（3DES + HMAC-SHA1）加密，不做版本分支（Java 17 读 legacy 无问题）

## 2. 环境检查 `src/env_check.py`

- `check_environment() -> EnvInfo`：`shutil.which("keytool")` + `keytool -J-version` 解析版本，要求 Java >= 8；Python 读 `sys.version_info` 要求 >= 3.9
- `EnvInfo`：`java_ok, java_version, keytool_path, python_ok, python_version, errors`
- 环境不满足（Java 缺失/过低/Python 过低）→ 界面红字中文提示 + **禁用「生成」按钮**
- 满足 → 绿字：`环境检查：Java 1.8.0_332 ✓ · Python 3.11.5 ✓`（状态区第一行，常驻，不随校验清除）

## 3. 便携包结构 `dist/pem2jks-portable.zip`

```
pem2jks-portable/
├── run.bat                   # cd /d "%~dp0" → start python\pythonw.exe -m src.main
├── README.txt                # 客户中文使用说明（前提：Java 8+）
├── python/                   # python-3.11.5-embed-amd64 解压 + 改 python311._pth
│   ├── python311._pth        # python311.zip / . / .. / Lib\site-packages
│   └── Lib/site-packages/    # 解压的 wheel：PySide6-Essentials 6.12.1、shiboken6 6.12.1、
│                             # cryptography 48.0.0、cffi 2.0.0、pycparser 3.0
└── src/                      # 应用 .py 文件
```

- 构建脚本 `packaging/build_portable.py`（可重复执行，清空重建）：
  下载 embeddable zip 与 5 个 pinned wheel 到 `packaging/cache/`（cached）→ 解压 → 改 `_pth` → 拷贝 src/run.bat/README.txt → zip 到 `dist/`
- 验证脚本 `packaging/verify_portable.py`：解压 zip 到临时目录，用 Java 8 优先的 PATH 与默认 PATH 各跑一次 offscreen GUI 全流程（证书生成→校验→生成 JKS→对应 keytool -list 复核）

## 4. 测试

- `tests/test_jks_builder.py` 新增：Java 8 keytool（存在时，否则 skip）能转换并打开 build_jks 产物
- `tests/test_env_check.py`：parse_java_version / java_major / check_environment（mock）各场景
- `tests/test_gui_flow.py` 新增：环境正常显示绿字；环境失败红字且按钮禁用
- 便携包端到端：verify_portable.py 在 Java 8 与 Java 17 下均通过
