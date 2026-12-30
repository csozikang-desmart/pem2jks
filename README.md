# PEM → JKS 证书转换工具

一款本地图形化工具：基于 PEM 格式的证书与私钥生成 Java 的 JKS keystore，支持证书链校验与缺失证书的自动下载补齐。

![主界面](docs/screenshots/ui-main.png)

## 功能特性

- **PEM 证书 + 私钥 → JKS**：调用 keytool（优先使用内置 Java 8 运行时）生成标准 JKS，兼容 Tomcat / Spring 等 Java 应用。
- **私钥密码可自定义**：私钥密码（keypass）可与 Keystore 密码（storepass）不同；留空默认与 Keystore 密码一致。
- **证书与私钥匹配校验**：比对公钥指纹，不匹配时红字提示并阻止生成。
- **证书链完整性检查**：
  - 自动解析证书文件中内嵌的 CA 证书（中间证书 / 根证书）以及可选的外部 CA 链文件；
  - 逐级校验签名关系：断链红字阻止生成；缺根/缺中间证书黄字提示，不阻止生成；
  - 支持交叉签名证书链（自动优先选择能走到自签名根的完整路径）。
- **解析并校验证书 PEM 内嵌的 CA 证书**，判断上下层链路关系是否正确。
- **AIA 自动补齐缺失证书**：证书链缺少根证书或中间 CA 时，点击「自动下载缺失证书」（需联网），工具会通过证书 AIA（caIssuers）地址自动下载并**逐张验签**后补齐，生成 JKS 时一并导入完整证书链。
- **别名**：留空自动取证书 CN；**输出路径**可留空（默认生成在证书同目录，以 CN 命名）。
- **运行环境自检**：启动时检查 Java（>= 8）与 Python（>= 3.9）；便携包内置 Java 8 与 Python 3.11，客户机无需安装任何环境。
- **商务风格界面**：Tkinter 实现，零第三方 GUI 依赖，兼容 Windows 7 / 8 / 10 / 11 与 Windows Server。

### 缺根证书时的提示与自动下载按钮

![缺根提示与自动下载](docs/screenshots/ui-missing-root.png)

## 便携版（客户交付）

**下载地址**：[Releases 页面](https://github.com/csozikang-desmart/pem2jks/releases/latest) → 下载 `pem2jks-portable.zip`（约 50 MB）。

便携包已内置：

- Python 3.11 embeddable 运行时与全部依赖库（cryptography / cffi / pycparser、Tcl/Tk）；
- Java 8 最小运行时（keytool 所需，OpenJDK 8u332）。

客户机只需 **64 位 Windows（Windows 7 及以上）**，**无需安装 Java 和 Python**：

1. 解压整个压缩包（不要只拷贝 `run.bat`）；
2. 双击 `run.bat` 启动图形界面；
3. 界面顶部状态区会显示环境检查结果：`环境检查：Java 1.8.0_332 ✓ · Python 3.11.5 ✓`。

> 注意：Keystore / 私钥密码请使用英文、数字与常见 ASCII 符号（Java keytool 不支持非 ASCII 密码）。

## 使用步骤

1. 选择「证书文件」（.pem / .crt / .cer）与「私钥文件」（.pem / .key）；证书文件内如已包含中间证书/根证书会自动识别并参与链校验；
2. 如有额外的 CA 链文件，在「CA 链（可选）」中选择（支持任意扩展名文件）；
3. 查看状态区：证书与私钥是否匹配、证书链是否完整（断链红字阻止生成，缺根黄字提示；缺根时可点「自动下载缺失证书」）；
4. 填写 Keystore 密码；私钥密码可自定义，留空则与 Keystore 密码一致；
5. 输出路径可留空（默认生成在证书同目录、以证书 CN 命名）；
6. 点击「校验并生成 JKS」，成功后点「打开所在文件夹」查看输出。

## 从源码运行

环境要求：

- Python 3.11+（需带 Tkinter，Windows 官方 Python 默认自带）
- `pip install -r requirements.txt`
- Java JDK 8+（keytool 在 PATH 中，或安装到常见 Java 目录）

运行：

```bash
python -m src.main
```

或双击 `run.bat`。

## 测试

```bash
python -m pytest tests -v
```

测试覆盖：PEM 解析与私钥匹配、证书链检查（断链/缺根/交叉签名）、PKCS12+keytool 生成（含 Java 8 keytool 兼容性）、环境检查、AIA 自动补齐（注入假下载，不联网）、GUI 流程。

## 打包便携版

```bash
python packaging/build_portable.py   # 生成 dist/pem2jks-portable.zip
python packaging/verify_portable.py  # 验证（Java 8 / 默认 Java / 无 Java 三场景）
```

构建脚本从构建机 Python 安装目录拷贝 Tcl/Tk 运行文件、从本机 Java 8 安装目录拷贝 keytool 所需最小 JRE（可用环境变量 `PEM2JKS_JDK8_HOME` 指定 Java 8 路径）。便携包根目录附带 `THIRD_PARTY_LICENSES.txt`（Tcl/Tk、OpenJDK 8 及 Python 等第三方许可）。

## 项目结构

```
pem2jks/
├── src/
│   ├── main.py          # Tkinter 主界面（表单、实时校验、自动下载按钮、生成）
│   ├── pem_parser.py    # PEM 解析、私钥匹配、证书链完整性检查（含交叉签名处理）
│   ├── chain_fetch.py   # AIA 自动下载补齐缺失证书（下载+验签+逐级补齐）
│   ├── jks_builder.py   # PKCS12 打包 + keytool 转 JKS + 生成后自检
│   └── env_check.py     # 运行环境检查（内置 Java / 系统 keytool / Python 版本）
├── tests/               # pytest 测试套件
├── packaging/
│   ├── build_portable.py    # 便携包构建脚本
│   ├── verify_portable.py   # 便携包端到端验证脚本
│   ├── README.txt           # 客户使用说明
│   └── THIRD_PARTY_LICENSES.txt
├── docs/                # 设计文档、实现计划、界面截图
├── run.bat              # Windows 启动脚本
├── requirements.txt
└── README.md
```

## 许可

本项目采用 [Apache License 2.0](LICENSE) 许可。便携包内第三方组件（Tcl/Tk、Python、cryptography 等、OpenJDK 8）的许可声明见 `packaging/THIRD_PARTY_LICENSES.txt`。
