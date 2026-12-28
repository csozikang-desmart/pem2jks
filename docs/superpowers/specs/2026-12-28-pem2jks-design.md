# PEM → JKS 证书转换工具 设计文档

日期：2026年12月28日
状态：已确认（用户批准）

## 目标

本地图形化工具：基于 PEM 证书和私钥生成 JKS keystore，私钥密码可自定义（可与 keystore 密码不同），并校验证书与私钥是否匹配。界面为科技感蓝白风格。

## 技术栈

- GUI：Python 3.11 + PySide6（QSS 自定义样式）
- 证书处理：cryptography（已装 48.0.0）
- JKS 生成：cryptography 打包 PKCS12 → 调用本机 keytool（Java 17，Temurin）转 JKS
- 项目位置：`D:\202611\pem2jks`

## 界面（PySide6，蓝白科技感）

- 深蓝渐变背景（#0B1F3A → #123E6B）+ 白色圆角卡片，青蓝点缀（#38BDF8），细网格纹理
- 标题区：图标 + 「PEM → JKS 证书转换工具」
- 表单卡片字段：
  - 证书文件（.pem/.crt）
  - 私钥文件（.pem/.key）
  - CA 链文件（.pem，可选）
  - 别名 alias（默认自动取证书 CN）
  - Keystore 密码 + 确认
  - 私钥密码 + 确认（自定义，默认与 keystore 密码一致）
  - 输出路径（.jks）
- 「校验并生成」按钮
- 状态区：显示证书主体、有效期、证书与私钥匹配结果、证书链完整性（链序/缺根/断链）、生成结果；密码输入框带显隐切换

## 校验逻辑（选择文件后即时校验）

1. PEM 解析：证书、私钥均可正确解析；私钥支持 PKCS8 / RSA / EC；私钥本身加密时，在表单中内联显示「私钥文件密码」输入框（不用原生对话框）
2. 匹配校验：比较证书公钥与私钥公钥 SHA256 指纹，不匹配红字提示「证书与私钥不匹配」并阻止生成
3. 证书链完整性检查（提供 CA 链文件时）：
   - 链序与签名校验：验证 叶子 → 中间 CA → 根 逐级签名关系（issuer/subject 匹配 + 公钥验签），任一环节断裂红字提示「CA 链在 XX 与 XX 之间断链」并阻止生成
   - 缺根检查：链条末端证书非自签名时，黄色警告提示「未提供根证书」，不阻止生成（部分场景仅需叶子+中间证书）
   - 重复证书检测：CA 链中与叶子证书相同则提示
4. 私钥已加密且密码错误时明确提示

## 生成流程

1. `cryptography` 打包 cert + key + CA 链 → 临时 PKCS12（密码 = keystore 密码，私钥密码同 storepass）
2. `keytool -importkeystore -srckeystore <tmp>.p12 -srcstoretype PKCS12 -srcstorepass <密码> -deststoretype JKS -deststorepass <密码> -destkeypass <私钥密码> -alias <alias> -noprompt` 生成 JKS
3. 成功显示输出路径 + 「打开所在文件夹」按钮；删除临时文件

## 错误处理

全部失败场景（密码错误、格式不对、匹配失败、keytool 异常）在状态区以红色卡片显示中文原因，不弹原生对话框。

## 测试

用 openssl/keytool 自建 CA 生成测试证书+私钥，覆盖场景：匹配、不匹配、含完整 CA 链、缺根（只有中间 CA）、断链（中间 CA 与叶子不配套）、加密私钥；用 `keytool -list` 验证生成的 JKS 可正常打开且 alias/密码正确。
