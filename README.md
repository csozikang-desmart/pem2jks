# PEM → JKS 证书转换工具

本地图形化工具：基于 PEM 证书与私钥生成 JKS keystore。

## 功能
- PEM 证书 + 私钥 → JKS（调用本机 keytool，兼容 Tomcat / Spring 等）
- 私钥密码可自定义（可与 Keystore 密码不同）
- 证书与私钥匹配校验（公钥指纹比对，不匹配阻止生成）
- 证书链完整性检查：断链阻止生成；缺根黄字警告
- CA 链文件（可选）一并导入
- 别名留空自动取证书 CN；私钥密码留空默认与 Keystore 密码一致

## 依赖
- Python 3.11+（需带 Tkinter，Windows 官方 Python 默认自带）
- `pip install -r requirements.txt`
- Java JDK（keytool 在 PATH 中）

## 运行
双击 `run.bat`，或：
```bash
python -m src.main
```

## 测试
```bash
python -m pytest tests -v
```

## 打包给客户（便携版）

```bash
python packaging/build_portable.py   # 生成 dist/pem2jks-portable.zip
python packaging/verify_portable.py  # 验证（Java 8 与默认 Java 各跑一遍）
```

便携包内置 Python 3.11 与全部依赖库，并内置 Java 8 最小运行时（keytool），客户机只需 64 位 Windows（Windows 7 及以上），无需安装 Java 与 Python。Keystore/私钥密码仅支持 ASCII 字符（Java keytool 不支持非 ASCII 密码）。便携包根目录含 `THIRD_PARTY_LICENSES.txt`（Tcl/Tk、OpenJDK 8 及 Python 等第三方许可）。
