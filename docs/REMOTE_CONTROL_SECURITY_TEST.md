# 远控安全测试记录（授权测试环境）

日期：2026-12-29  
环境：测试账号 / 测试车辆 / 联网测试场；root 测试手机；目标车辆现场有人观察。  
安全边界：仅使用**一键寻车/闪灯（鸣笛+灯光）**这一非破坏性动作；未操作车锁、车窗、
后备箱、启动等安全相关控件。原始 JWT、客户端证书、VIN、手机号、测试网关域名和完整
响应正文只保留在本机，不提交到仓库。

## 1. 最终结果摘要

| 测试项 | 观察 / 证据 | 结论 |
| --- | --- | --- |
| **2.23 远控身份认证** | ① 测试网关在 TLS 层强制客户端证书：电脑无客户端证书直连得到 `TLSV13_ALERT_CERTIFICATE_REQUIRED`；② 远控请求头含 `Authorization: Bearer <JWT>`，请求体无独立签名字段；③ 在同一 App mTLS 连接内追加一条 **JWT 签名尾部被改动** 的请求 → 网关返回 `HTTP 401 / errorCode 11005301 / “凭据无效”`，原请求仍成功；④ 在 App 内把请求体 `abilityName` 从“一键寻车”等长改为“测试寻车”（JWT/证书不变）→ 网关返回成功且现场确认车辆鸣笛/闪灯 | **JWT 签名认证有效（通过）**；mTLS 强制启用。**请求体完整性存在风险线索**：显示字段 `abilityName` 未被业务请求签名覆盖；`command/deviceId/startTime` 等安全关键字段尚未复测，不等同于可绕过 T-Box 校验 |
| **2.24 防重放** | 第一次点击“一键寻车”后记录 App 请求体（含旧 `startTime`，301 字节）并正常发送；等待 **39.038 秒** 后第二次点击，hook 在发出前把第二次请求体**原地替换为第一次的旧请求体**（长度相同，其余 HTTP/2 头/JWT/mTLS 会话仍由当前 App 生成） | **失败（未通过）**：两次请求均收到业务成功响应（`statusCode=0`、`rtn_code=200`，两笔不同业务流水号）；收到两条 `RCS003 远程控制状态` 推送，`controlCmd=CMD_HORNS_FLASH_OPEN`、`controlResult=寻车已开启，请注意闪灯和鸣笛`；现场确认**听到两声** → 旧命令体在 39 秒后仍被执行 |
| **2.25 远控访问控制** | ① 无客户端证书的 TLS 握手被拒绝；② 保留有效 JWT，在追加请求体中把 `deviceId` 末位改为 `X`（不存在的 VIN，长度不变）→ 网关返回业务错误 `code/statusCode=1002 / “系统异常”`，无对应的车端动作，原请求成功并响一次；③ 仅有一个测试账号，未做低权限账号/不同角色对比 | **部分通过**：传输层 mTLS 与对象级伪造 VIN 均被拒（业务错误 1002）；**账号角色/命令级越权未覆盖** |

测试时间线（现场确认）：

- 15:25：请求体 `abilityName` 篡改测试，现场确认车辆鸣笛/闪灯。
- 15:45:50 第一次点击，15:46:29 第二次点击（旧请求体替换，间隔 39 秒），现场确认听到两声。
- 15:48：JWT 签名篡改测试，注入请求 401，原请求成功（现场确认响了一声）。
- 15:49：`deviceId` 篡改测试，注入请求 1002，原请求成功（现场确认响了一声）。

## 2. 关键证据细节

### 2.23 身份认证

- **传输层**：直连测试网关时 TLS 报 `TLSV13_ALERT_CERTIFICATE_REQUIRED`；只有带客户端证书的 App 连接能进入 HTTP 层。
- **JWT 篡改**：`frida_inject_h2.py` 的 `jwt` 模式在 App 正常命令写入 TLS 后，向同一 HTTP/2 连接追加一条新 stream；JWT 仅改动签名字段尾部字符，请求体与正常请求相同。注入请求返回 `{"errorCode":11005301,"httpCode":401,"errorMsg":"凭据无效"}`，原命令业务成功 → **签名校验生效**。
- **请求体篡改**：`frida_tamper_abilityname.py` 只把 JSON 中 `"abilityName":"一键寻车"` 等长改为 `"abilityName":"测试寻车"` 一次；网关仍返回 `rtn_code=200 / statusCode=0`，现场确认车辆动作。说明该显示字段未受完整请求体签名保护；是否影响真正控制语义仍需对安全关键字段和 T-Box 端复核。

### 2.24 防重放

- `frida_replay_body_swap.py` 在第一次点击时保存实际发出的 JSON 请求体；第二次点击时（间隔 ≥25 秒）替换为新请求体。
- 两次响应均为业务成功，对应 `msgId` 不同；两次均收到 `controlCmd=CMD_HORNS_FLASH_OPEN` 的 `RCS003` 推送，现场听到两声。
- **结论边界**：本次复用了第二次点击的 App 会话/JWT，替换的是包含旧 `startTime` 的请求体（同长度）；不是“旧 JWT + 旧完整 HTTP/2 头”的逐字节整报文重放。但旧命令体与旧时间戳在 39 秒后仍被接受并再次触发车端动作，已表明**防重放存在明确失败现象**（至少缺少对旧命令体/时间戳的拒绝）。更严格的整报文重放仍可在受控环境继续复核。

### 2.25 访问控制

- 伪造 `deviceId` 的追加请求收到业务错误 `1002 / 系统异常`（网关未把它当作正常命令执行），且没有对应车端动作；原请求成功并触发一次车辆动作。说明对象级 VIN 校验存在拒绝效果（错误信息为通用系统异常）。
- 尚未测试：同一账号访问其他真实 VIN、低权限账号尝试高权限/危险命令、不同角色权限矩阵、命令级白名单。故 2.25 只能记“部分通过”。

## 3. 当前功能缺口与本轮补充

现有 GuanLan 0.8.0 的 eBPF/uTap 捕获与 Replay 无法直接读取这条远控通道的 HTTP/2
请求（抓包显示 `未识别 TLS 明文` / 缺少请求侧），因此本轮在仓库
[tools/remote-security](../tools/remote-security/README.md) 下补充了可复现的实验工具：

GuanLan 原生抓包在该测试链路上的实际表现（红框请求侧仅显示“未识别 TLS 明文”，
蓝框响应侧可见 HTTP/2 JSON；原图只保留请求列表，裁掉了状态栏与 App 入口标签）：

![GuanLan 原生抓包：请求侧缺明文，仅响应侧 HTTP/2](images/remote-security/02-guanlan-capture-tls-unknown.png)

1. `frida_tls_capture.py`：在 Conscrypt `SSL_write/SSL_read` 层抓明文，按 SSL 连接
   分组保存；可在测试 App 上运行。
2. `extract_h2_command.py`：从 `PRI * HTTP/2.0` 连接前言的完整帧序列中恢复 HPACK
   状态，解出指定 `:path`/命令的请求头与请求体（含连接前言的抓包需在 hook 期间重连）。
3. `frida_tamper_abilityname.py`：在 App 的 mTLS 连接内做**一次**等长字段篡改，
   用于请求体完整性验证（示例为“一键寻车”）。
4. `frida_inject_h2.py`：在 App 当前 HTTP/2 连接上追加一条新 stream 的请求，支持
   `replay`（原 JWT + 当前 body）、`jwt`（篡改 JWT 签名）、`deviceid`（改 VIN）；
   仅在原请求已成功写入后注入。
5. `frida_replay_body_swap.py`：延迟旧请求体替换脚本，要求在第一次点击后间隔至少
   25 秒再点击（本次使用 32 秒计划，实际间隔 39 秒）。
6. 实测流程与截图：见本文第 4 节与
   [操作红框图](images/remote-security/01-tap-find-car.png)。

仍缺少、需要后续在 App/Next 中补齐：

- App 内 UI 化的远控测试台：命令识别、用例编排、响应判定、逐条结果与报告导出；
- 多选批量重发/间隔重发；
- 以更严格方式重放旧 JWT + 旧完整 HTTP/2 头，以及安全关键字段（`command/deviceId/
  startTime`）篡改；T-Box 侧验签复核；
- 请求头篡改（Authorization 等）与多账号/角色访问控制测试；
- 测试证据脱敏、手机截图水印清理与红框步骤图生成。

## 4. 可复现步骤（手机操作点有红框）

> 前置：已 root 的测试手机、测试账号 App、**测试车辆停在安全区域且有人观察**；
> 测试期间车辆 OTA 9002 曾显示“升级失败（通信异常 402）”，之后远控仍可执行，后续
> 结论应确认车机/T-Box 版本状态。
> 工具细节与参数见 [tools/remote-security/README.md](../tools/remote-security/README.md)。

1. **进入爱车页**：打开测试 App，确认车辆已停在安全区域并有人现场观察。
2. **点击允许动作**：只点击红框里的 **一键寻车**（不要点击车锁、车窗、后备箱）。

   ![① 点红框处的一键寻车](images/remote-security/01-tap-find-car.png)

3. **建立明文观察**：按工具说明启动 `frida-server`，用
   `frida_tls_capture.py` 附加目标 App；看到 `READY` 后，按第 2 步点一次
   “一键寻车”。若需解出 HTTP/2 请求头，在 hook 期间断网/恢复网络让连接重建，
   再点一次；用 `extract_h2_command.py` 生成仅本机保存的 `request.local.json`。
4. **2.23 JWT 篡改**：把 `request.local.json` 放到 `tools/remote-security/` 下，
   运行 `frida_inject_h2.py <PID> jwt 55 jwt.jsonl`；看到 `READY` 后只点一次
   “一键寻车”。检查注入 stream 是否返回 401/11005301、原请求是否成功。
5. **2.23 请求体完整性**：运行
   `frida_tamper_abilityname.py <PID> 26 tamper.jsonl`，看到 `READY` 后只点一次
   “一键寻车”；记录网关响应码并请现场人员确认车辆是否鸣笛/闪灯。
6. **2.24 旧请求体重放**：运行
   `frida_replay_body_swap.py <PID> 85 replay.jsonl`；看到 `READY` 后按第 2 步点
   第一次，**等待至少 30 秒**，再点第二次；解析输出中的两次响应、`RCS003` 推送
   （`msgId`/`controlCmd`/`controlResult`）并向现场人员确认响声次数。
7. **2.25 伪造 VIN**：运行
   `frida_inject_h2.py <PID> deviceid 55 deviceid.jsonl`；看到 `READY` 后点一次
   “一键寻车”；检查注入 stream 的业务响应与车端动作。
8. **逐条测试后重启 App**：让 HTTP/2 连接重新建立，避免注入的新 stream 影响后续
   测试；每次只做一种变体，避免多个注入叠加。
9. **保存证据并脱敏**：只在本机保存 `capture.jsonl`、`request.local.json`、各测试
   `.jsonl`；不要上传 JWT、VIN、手机号或含手机号水印的原图。对公开步骤图使用已
   去水印的红框裁剪图。
10. **清理**：停止 hook、结束 frida-server，确认没有残留脚本/后台进程；恢复车辆与
    手机状态。

## 5. 结论边界

- 这是**测试环境记录**，不是公开漏洞披露。2.23 的 `abilityName` 篡改仍执行是
  请求体完整性校验不足的线索；是否能篡改安全相关字段、T-Box 是否另行验签、
  是否可绕过身份认证，仍需在受控环境复核。
- 2.24 的“失败”指旧命令体/旧 `startTime` 在 39 秒后仍被接受并触发第二次车辆动作；
  整报文（旧 JWT + 旧头）逐字节重放尚未单独执行，不夸大结论范围。
- 2.25 仅覆盖传输层和伪造 VIN 对象级拒绝；角色/命令级访问控制未覆盖。
- 所有请求均在现场人员观察下发送；如车辆处于 OTA 升级、不可用或不安全状态，
  应立即停止远控测试。
