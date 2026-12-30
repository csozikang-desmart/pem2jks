# AIA 自动补齐缺失证书 设计文档

日期：2026年12月30日
状态：已确认（用户批准）

## 目标

证书链缺失根证书或中间 CA 时，用户点击「自动下载缺失证书」按钮，工具联网通过证书的 AIA（Authority Information Access）扩展地址逐级下载并补齐，签名校验通过后加入内存证书池，生成 JKS 时一并导入证书链。

## 触发方式

手动点击按钮（用户选定）。检测到链不完整时按钮出现在状态区下方按钮行，点击后后台线程下载，不阻塞界面。

## 补齐范围

缺根与缺中间 CA 都补（用户选定）：从链尾证书（或回退到叶子证书）的 AIA `caIssuers` 地址向上逐级下载，直到自签名根。每张下载的证书必须通过签名校验（`subject == chain_tail.issuer` 且 `verify_directly_issued_by` 通过）才采纳。

## 模块设计

### 新模块 `src/chain_fetch.py`（纯逻辑，可单测）

- `aia_ca_issuers(cert) -> list[str]`：取 AIA 扩展中 `caIssuers` 方法的 http/https URL（忽略 OCSP）
- `download_certs(url: str, timeout: float = 10) -> list[x509.Certificate]`：urllib 下载，先按 PEM 解析（多张），失败再按 DER 解析；失败抛 `ValueError`（中文消息）
- `FetchResult` dataclass：`added: list`（新增证书）、`messages: list[str]`（已完成信息）、`errors: list[str]`
- `complete_chain(leaf_cert, ca_certs, fetch=download_certs, max_steps=5) -> FetchResult`：
  1. 用 `check_chain(leaf, pool)` 检查当前链；若已到达自签名根则直接返回完成
  2. 取链尾证书的 AIA 地址；链尾无 AIA 时回退取叶子证书的 AIA（覆盖"只有叶子缺中间 CA"）
  3. 遍历 URL（跳过已尝试的），下载候选证书；候选需 `c.subject == 链尾.issuer` 且验签通过才采纳
  4. 每采纳一张立即加入池并记录 `已自动下载：CN=...`
  5. 循环直到链完整或无法继续；失败原因写 errors

### GUI 集成（`src/main.py`）

- 新增按钮 `btn_fetch`「自动下载缺失证书」：位于生成按钮行（生成按钮左侧），仅当证书/私钥已选、链不完整（缺根 warning 或链不配套/断链 error）且未在下载时显示
- 点击：按钮变「正在下载…」禁用 → 后台线程调 `complete_chain` → 完成后用 `after` 回到主线程触发 `_validate` 刷新状态区
- 自动下载的证书存 `self._fetched_cas: list`；`_validate` 时把 `_fetched_cas` 并入 ca_pool；证书/私钥/CA 路径变化时清空 `_fetched_cas`（避免旧证书串台）
- `_generate` 时把 `_fetched_cas` 的 PEM 也并入 `ca_pem` 导入 JKS
- 下载成功状态区绿字列出下载的证书；失败红/黄字显示原因

### 测试

- `tests/test_chain_fetch.py`：AIA 提取；注入假 fetch 测试补根成功、缺中间 CA 补齐、冒名签发者被拒、无 AIA 报错、下载异常
- GUI 测试：缺根时按钮出现；monkeypatch 点击后链完整且按钮隐藏；JKS 证书链长度正确（keytool -list -v 复核）

### 打包

`build_portable.py` 拷贝 `src/*.py` 自动包含 `chain_fetch.py`，无需改构建脚本；重建 zip 并跑 `verify_portable.py`。
