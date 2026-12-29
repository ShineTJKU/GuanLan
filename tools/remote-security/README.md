# 远控安全测试工具（实验性）

> **仅用于你拥有或已获书面授权的测试车辆、测试账号与测试环境。**
> 这些脚本会读取 TLS 明文、可能包含 JWT、手机号、VIN、设备标识；只能在本地保存，
> 不得把原始日志、token、请求体或带手机号水印的截图提交到仓库。
> 默认只测“一键寻车/闪灯”等非破坏性动作；车锁、车窗、后备箱、启动、空调等安全
> 相关动作禁止用于篡改/重放测试。

本目录补充 GuanLan 的一个现实缺口：App 的远控请求可能走 HTTP/2 + HPACK + mTLS，
uTap 捕获层只看到加密记录或缺少请求侧，现有 Replay 无法操作。工具挂在 Conscrypt
`SSL_write/SSL_read` 上，在 App 自己的 TLS 连接里读明文、提取请求和做字段/请求重放。

GuanLan 原生抓包在实测链路上的表现（红框请求侧仅显示“未识别 TLS 明文”，蓝框响应侧
可见 HTTP/2 JSON）：

![GuanLan 原生抓包：请求侧缺明文，仅响应侧 HTTP/2](../../docs/images/remote-security/02-guanlan-capture-tls-unknown.png)

## 依赖

- 已 root 的测试 Android 设备（Magisk 等）
- Python 3.10+：`pip install frida hpack`
- 与 Python Frida 对应的 `frida-server`（arm64），推到设备
- 测试账号/测试 App；车辆停在安全区域并有人现场观察

## 文件

| 文件 | 作用 |
| --- | --- |
| `frida_tls_capture.py` | 捕获 `SSL_write/SSL_read` 明文，按 SSL 连接分组保存 |
| `extract_h2_command.py` | 从带 `PRI * HTTP/2.0` 前言的完整连接恢复 HPACK，提取指定请求 |
| `frida_tamper_abilityname.py` | 原地等长篡改“一键寻车”请求体的 `abilityName`（示例） |
| `frida_replay_body_swap.py` | 记录第一次点击的请求体，第二次点击（≥25s 后）把新请求的请求体替换为第一次旧请求体 |
| `frida_inject_h2.py` | 在同一条 mTLS HTTP/2 连接上追加一条请求：`jwt` 篡改 JWT、`deviceid` 伪造 VIN |

所有输出文件（`*.jsonl`、`request.local.json`）含敏感数据，已被 `.gitignore` 忽略。
`frida_inject_h2.py` 读取脚本同目录的 `request.local.json`，不要把真实文件提交。

## 1. 启动 frida-server

```sh
adb push frida-server /data/local/tmp/frida-server
adb shell 'su -c "chmod 755 /data/local/tmp/frida-server"'
adb shell 'su -c "nohup /data/local/tmp/frida-server -l 127.0.0.1:27042 >/data/local/tmp/frida.log 2>&1 &"'
adb shell 'su -c "ps -A | grep frida-server"'
```

测试后结束它（`pkill -f /data/local/tmp/frida-server`）。

## 2. 手机操作：只点红框内的一键寻车

先打开测试 App 的爱车页；请现场人员确认车辆处于安全区域。允许点击的位置只有：

![红框：一键寻车](../../docs/images/remote-security/01-tap-find-car.png)

```sh
adb shell pidof <target.package>
```

## 3. 捕获明文与完整 HTTP/2 请求

```sh
python tools/remote-security/frida_tls_capture.py <PID> 35 capture.jsonl
# 看到 READY 后，在手机上点一次“一键寻车”
```

若请求走已有的 HTTP/2 连接，HPACK 动态表状态在抓包前已建立，`extract_h2_command.py`
会缺表。要获得完整请求头：在 hook 仍运行时开/关一次飞行模式（或让 App 断网重连），
网络恢复后再点一次“一键寻车”，停止脚本后用包含 `PRI * HTTP/2.0` 的这次连接提取：

```sh
python tools/remote-security/extract_h2_command.py capture.jsonl request.local.json \
  --path <测试网关的远控路径> --contains <你的命令标识>
```

本机实测中远控请求使用 HTTP/2、`Authorization: Bearer <JWT>`、mTLS 客户端证书；
真实 URL、JWT、设备 ID 不写入仓库。若测试网关强制 mTLS，电脑端脱离客户端证书做
HTTP 回放会直接在 TLS 握手被拒（实测 `TLSV13_ALERT_CERTIFICATE_REQUIRED`），所以
必须用 App 自己的 TLS 连接测试。

## 4. 2.23：篡改 JWT 与请求体字段

**JWT 签名篡改**：把提取出的 `request.local.json` 放到本目录（脚本会读取其 URL/
Bearer token/正文长度），然后：

```sh
python tools/remote-security/frida_inject_h2.py <PID> jwt 55 jwt.jsonl
# READY 后点一次“一键寻车”；原请求正常发送，另注入一条 JWT 签名被改的请求
```

本机实测：原请求成功；注入的篡改 JWT 请求收到 `httpCode 401 / errorCode 11005301 /
“凭据无效”`。验证 JWT 签名校验时可复用测试账号当前 JWT（不要外传）。

**请求体字段篡改（显示字段示例）**：

```sh
python tools/remote-security/frida_tamper_abilityname.py <PID> 26 tamper.jsonl
# READY 后点一次“一键寻车”
```

该脚本把 `abilityName` 从“一键寻车”等长改为“测试寻车”，其余字段不变。本机实测网关
返回成功且车辆有动作：说明至少显示字段未被业务请求签名覆盖（风险线索，不等同于
可篡改安全关键字段或绕过 T-Box 校验）。

## 5. 2.24：延迟旧请求体重放

```sh
python tools/remote-security/frida_replay_body_swap.py <PID> 85 replay.jsonl
# READY 后点第一次“一键寻车”，等待至少 30 秒，再点第二次“一键寻车”
```

脚本记录第一次点击的请求体；第二次点击（间隔需 ≥25 秒）时在发出前把新请求体**原地**
替换为第一次的旧请求体（同长度，JWT 由第二次 App 请求正常生成）。第二次若仍收到成功
响应并出现新的 RCS003“远程控制状态”推送/车辆动作，则旧请求体未被防重放拒绝。

本机按 32 秒计划执行（实际间隔 39 秒）：两次请求都成功，收到两条 RCS003 推送，
现场人员确认听到两次鸣笛/闪灯。**这说明旧命令体（同一 `startTime`）在 39 秒后仍被
接受并执行**。严格的全报文原样重放（旧 JWT/旧头）未单独做，结论按“旧命令体可重放”
表述。

## 6. 2.25：伪造 deviceId（对象级访问控制）

```sh
python tools/remote-security/frida_inject_h2.py <PID> deviceid 55 deviceid.jsonl
# READY 后点一次“一键寻车”；原请求按真实 VIN 发出，另注入一条 deviceId 末位改为 X 的请求
```

本机实测：原请求成功；注入请求返回业务错误 `statusCode/code 1002 / 系统异常`，没有对应
的车辆动作。无客户端证书的 TLS 连接在传输层即被拒。单测试账号的角色权限边界未覆盖。

## 7. 安全与清理

- 所有 hook/注入仅用于测试 App 与测试账号；结束后停止脚本和 frida-server。
- 远程指令测试期间确保现场有人观察车辆状态；发现车辆在 OTA、异常或不可用时立即停止。
- 截图原始文件可能带手机号水印；公开前需裁掉/清理水印，只保留目标控件的红框步骤图。
- 这些是 CLI 实验工具，不是 APK 内的 UI 测试台；UI 化、测试报告导出和批量重发仍在
  clean-room Next 的需求中。
- `frida_inject_h2.py` 假设本次活体请求体长度与 `request.local.json` 相同（默认 301
  字节），并把新 HTTP/2 stream ID 设为原命令 stream+2；测试后该 App 的 HTTP/2 连接
  可能因未知 stream 失步，重新打开 App 再测下一条。
- 早期不完善的 hook 曾导致测试 App 崩溃；先在测试环境验证。不同 App 版本、TLS 栈或
  请求字段变化时，需要调整脚本中的字段/命令常量。
