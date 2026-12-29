# 远控安全测试工具（实验性）

> **仅用于你拥有或已获书面授权的测试车辆、测试账号与测试环境。**  
> 这些脚本会读取 TLS 明文（可能包含 JWT、手机号、VIN、设备标识），只能在本地保存，
> 不得把原始日志、token 或截图水印提交到仓库。默认仅测试**一键寻车/闪灯**等
> 非破坏性动作；不要对车锁、车窗、后备箱、启动、空调等安全相关动作做篡改/重放。

本目录补充当前 GuanLan 的一个现实缺口：当 App 的远控请求使用 HTTP/2、HPACK 与
mTLS 时，uTap 捕获层可能只看到加密记录或缺少请求侧，现有 Replay 无法直接篡改。
这里的 Frida 工具挂在 Conscrypt `SSL_write/SSL_read` 上，先拿到明文，再做字段篡改
验证。

## 依赖

- 已 root 的测试 Android 设备（Magisk 等）
- Python 3.10+；`pip install frida hpack`
- 与 Python Frida 版本匹配的 `frida-server`（arm64）推到设备上
- 目标 App 的**测试账号与测试环境**；车辆停在安全区域并有人现场观察

## 1. 启动 frida-server

```sh
adb push frida-server /data/local/tmp/frida-server
adb shell 'su -c "chmod 755 /data/local/tmp/frida-server"'
adb shell 'su -c "nohup /data/local/tmp/frida-server -l 127.0.0.1:27042 >/data/local/tmp/frida-server.log 2>&1 &"'
```

测试完成后结束 `frida-server`，不要长期保留。

## 2. 启动 App 并取得 PID

在手机上进入授权测试 App 的“爱车页”。红框处是本次允许点击的**一键寻车**：

![红框：一键寻车](../../docs/images/remote-security/01-tap-find-car.png)

```sh
adb shell pidof <target.package>
```

## 3. 挂 SSL 明文 hook 并点一次“一键寻车”

```sh
python tools/remote-security/frida_tls_capture.py <PID> 35 capture.jsonl
# 看到 READY 后，在手机上点红框处的“一键寻车”
```

脚本输出 `write`/`read` 的明文预览；完整数据在 `capture.jsonl`。
如果你的目标请求走的是已有 HTTP/2 连接，后续 `extract_h2_command.py` 可能因为缺少
连接开始时的 HPACK 动态表状态而解不出请求头。可以：

1. 在 hook 仍运行时短暂开/关飞行模式（或断开/恢复该 App 的网络）让连接重建；
2. 等网络恢复后，再点一次“一键寻车”；
3. 停止 hook 后从 `capture.jsonl` 提取这次带 `PRI * HTTP/2.0` 的连接。

> 不要在有 OTA 升级进行时、车辆不可用或不安全时触发远控。

## 4. 提取命令请求（本地敏感文件）

```sh
python tools/remote-security/extract_h2_command.py capture.jsonl request.local.json \
  --path <测试网关的远控路径> --contains <命令标识>
```

脚本会输出请求方法、URL、完整请求头与请求体；`request.local.json` 包含 Bearer JWT
等敏感信息，**不要提交**。示例命令标识由你的测试环境决定，本仓库不保存真实值。

## 5. 请求体字段篡改（示例：abilityName）

`frida_tamper_abilityname.py` 只做一件事：当 `SSL_write` 明文命中
`"abilityName":"一键寻车","command":"<你的命令标识>"` 时，把
`abilityName` 改成同字节长度的`测试寻车`一次，其余字段、JWT、TLS 客户端证书不变。
如你的测试环境字段/命令不同，请修改脚本顶部的字节数组常量。

```sh
python tools/remote-security/frida_tamper_abilityname.py <PID> 26 tamper.jsonl
# READY 后，在手机上再点一次红框处的“一键寻车”，现场观察车辆与响应
```

观察服务端响应与车辆动作是否仍成功。若仍返回成功且车辆执行，请把它记录为
“该字段未被请求签名完整性保护”的**线索**，并继续用安全相关字段复测后再定性；
单改显示字段不能直接等同于签名校验可被绕过。

## 6. 关于 mTLS（实测遇到）

当前测试环境的远控网关要求**客户端证书（mTLS）**：在电脑上直接向该网关发 HTTP
请求会在 TLS 握手阶段得到 `TLSV13_ALERT_CERTIFICATE_REQUIRED`，根本到不了应用层。
这是有效的传输层认证，但也意味着：

- 不能只拿到 Bearer JWT 就脱离 App 重放请求；
- 2.24 防重放需要在 App 的 mTLS 连接内重放原始 HTTP/2 请求，或由测试网关提供
  受控的客户端证书/重放测试接口；
- 不要把 App 的客户端私钥导出给其他客户端；这超出本工具范围，也存在密钥泄露风险。

## 已知限制

- 这是实验性命令行工具，**不是**当前 APK 的 UI 功能；App 内测试台/多选批量重发
  尚未实现（需求见 `docs/REMOTE_CONTROL_SECURITY_TEST.md` 与 clean-room Next 设计）。
- hook 依赖 Frida 和目标 App 使用系统 Conscrypt `libssl.so`；若 App 改用自定义/静态
  TLS 栈，需要扩展 hook 点。
- Java 层 hook（OkHttp Request 对象）在当前 Frida 17 环境还需要额外安装
  `frida-java-bridge`；本版使用 native SSL hook 已验证可用。
- 任何 hook/篡改测试都可能触发 App 崩溃或风控；先在测试 App、测试账号上验证。
