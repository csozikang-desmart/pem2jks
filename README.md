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
- Python 3.11+，`pip install -r requirements.txt`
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
