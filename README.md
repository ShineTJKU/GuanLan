# GuanLan（观澜）

<p>
  <a href="https://github.com/ShineTJKU/GuanLan/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ShineTJKU/GuanLan/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ShineTJKU/GuanLan/releases"><img alt="Release" src="https://img.shields.io/github/v/release/ShineTJKU/GuanLan?label=release"></a>
  <img alt="Android 9+ arm64 Root" src="https://img.shields.io/badge/Android-9%2B%20%C2%B7%20arm64%20%C2%B7%20Root-2463D4">
</p>

<p align="center">
  <img src="docs/images/branding/guanlan-icon-preview.png" width="430" alt="GuanLan（观澜）图标预览">
</p>

**旧内核也能抓包、改包的 Android Root 网络调试工具** —— 基于
[uTap](https://github.com/zhengziyi0117/utap) 二开（非镜像仓库），一个 App
同时提供免证书 eBPF 抓包、Linux 4.19 arm64 兼容采集、系统 CA + 本地透明代理的
实时改包 UI，以及电脑大屏协同。当前版本 **0.8.0** 已换用新图标与 GuanLan 品牌。

### 为什么是 GuanLan（我们的优势）

- **旧手机不用换**：为 Linux 4.19 arm64 做了专门的兼容采集路径，内核低于 5.5
  也能抓到 TLS 明文；已在 Xiaomi Mi 10（Android 13 / Linux 4.19.157 / Magisk 31.1）
  真机验证。不必为了抓包去换新设备或折腾内核。
- **抓包与改包一体化**：在同一个 App 内完成“看到明文 → 配置规则 → 实时改写 →
  一键测试”，不必把流量导出到电脑代理工具，也不用记 iptables 命令。
- **改包开箱即用、可控可恢复**：内置系统 CA 安装/移除、规则增删改与启停、代理
  启停、请求/改写计数、日志和测试请求 UI。只对规则命中的域名做 TLS 终结，其余
  HTTPS 原样透传；停止代理自动清理 iptables，重启手机后 CA 挂载自动失效。
- **电脑大屏协同**：内置零依赖、带口令保护的 Web Inspector；`adb forward` 后
  即可在电脑浏览器实时看包、搜索、导出 HAR。本机已实测浏览器渲染 129 条真实记录。
- **真机验证，不画饼**：CI 单测/lint/打包 + Mi 10 端到端实测。真实请求
  `https://example.com/` 返回 HTTP 200 且响应标题被改写为
  `GuanLan 实时改包成功`，计数 `requests=1, rewrites=1`；验证记录、截图与限制
  全部公开在 [docs/VALIDATION.md](docs/VALIDATION.md) 和
  [图文教程](docs/REALTIME_REWRITE_TUTORIAL.md)。
- **面向远控安全测试的底层能力（实验）**：补充 Frida TLS 明文 hook、HTTP/2 请求提取
  与请求体/请求头测试工具，已在授权测试车/测试账号上完成 2.23/2.24/2.25 实测
  （JWT 篡改被拒、旧请求体重放被接受、伪造 VIN 被拒）；测试记录、限制与红框步骤见
  [docs/REMOTE_CONTROL_SECURITY_TEST.md](docs/REMOTE_CONTROL_SECURITY_TEST.md)。
- **继承 uTap 的完整抓包体验**：免证书 eBPF 抓包、HTTP/1.1 与 HTTP/2 重组、
  多类型解码预览、筛选、编辑重发、HAR 1.2 导出和本地工具箱继续保留。
- **许可证清晰**：本二开仓库按 **MIT + NO CLAUDE License（MITNC-1.0）** 发布；
  除 Anthropic 等 Excluded Party 外保留 MIT 风格权利，详见 [LICENSE](LICENSE)，
  上游来源与授权注意事项见 [NOTICE.md](NOTICE.md)。

> 说明：**抓包侧**继续免证书；**实时改包**走 A 方案（系统 CA + 本地透明代理），
> 仅支持 HTTP/1.1 正文、命中域名 SSL Pinning 会失败、IPv6 不重定向，详见下方
> 限制与教程。这是为了在当前 4.19 设备上立刻可用而做的取舍。

无需安装系统 CA 证书、不占用 VPN 槽位（不与代理软件冲突）、不向目标进程注入 Frida，在手机端直接捕获应用 TLS 明文流量，完成筛选、解码、编辑重发，并支持一键联动电脑浏览器大屏分析。

---

## 解决什么问题

在现代 Android 环境下调试或分析应用网络请求，传统抓包方式通常会遇到三个痛点：

* **代理 / VPN 模式（Charles / Reqable / PCAPdroid）**：需要安装系统 CA 证书，遇到 SSL Pinning / 双向认证容易失败，且占用 Android VPN 槽位，与代理工具冲突。
* **进程注入模式（Frida）**：需要向目标 App 注入动态库，容易触发反调试或风控闪退，且以命令行为主。
* **纯命令行 eBPF 工具（eCapture CLI）**：免证书能力很强，但在手机端需要手敲命令、找 `.so` 路径、做 `adb forward`，缺少顺手的移动端交互。

**GuanLan** 在 uTap 的 **eBPF 旁路采集** 与 **移动端原生抓包体验 + 电脑大屏协同**
之上，补齐旧内核兼容与 UI 化实时改包：选定 App、点击开始即可抓包，既保留无侵入
免证书的优势，也有接近 Reqable / DevTools 的日常使用体验。

---

## 核心功能

### 采集与目标控制
* **按应用 UID 精准过滤**：展示本机已安装应用（真实图标、名称、包名），按 UID 同时覆盖目标应用的主进程和子进程；在应用列表受限的 ROM 上自动通过 Root 包清单兜底。
* **一键冷重启目标应用**：开始抓包就绪后自动（或在运行中手动一键）冷重启目标应用，重新建立 TLS 连接，避免中途开始导致 HTTP/2 HPACK 动态表不完整。
* **实时挂载状态可见**：展示当前已成功挂载的 TLS 动态库清单、抓包时长、实时吞吐率；通知栏同步展示捕获条数并支持快捷清空与停止。

### 协议重组与正文预览
* **HTTP/2 & HTTP/1.1 重组**：按 `PID + SSL* + 生命周期` 隔离连接、按方向维护 HPACK 动态表并按 `stream` 关联请求与响应；支持 HTTP/1 分片头、chunked 编码与真实耗时 `durationMs` 统计。
* **多类型解码与预览**：单方向正文保留上限 **512 KB**，支持 **gzip / deflate / Brotli** 自动解压（上限 **1 MB**）；支持 JSON 可折叠树（一键展开 2 层、点击叶子复制值）、XML 缩进、图片、表单、Multipart、JSON Lines、SSE、gRPC 与无 schema Protobuf 字段预览，以及禁用 JS 与外网访问的 HTML / SVG 离线渲染。
* **本地编解码工具箱**：内置 JSON / Base64 / URL / Hex / Gzip / Brotli / Protobuf 链式转换，所有数据仅在本地处理。

### 筛选、重发与跨端协同
* **多维组合筛选**：支持域名多选/排除（含子域名边界匹配）、内容类型、状态码分组、请求方法、协议、仅看异常/截断、搜索范围（URL/Header/Body/全部）与排序；流量排行和应用列表支持点击直跳筛选。
* **原生请求编辑重发（Replay）**：详情页顶栏一键复制 cURL / URL，或直接打开编辑重发面板修改 Method / URL / Headers / Body 发起真实请求（不隐藏 301/302 重定向），直观对比响应状态码与正文。
* **标准 HAR 1.2 导出 & 电脑大屏协同（Web Inspector）**：支持导出标准 `.har`（兼容 Chrome DevTools / Charles / Proxyman / Reqable）与 JSON；内置零依赖本地 HTTP 服务（带 6 位随机访问口令），支持同 Wi-Fi 浏览器直连或 `adb forward` 在电脑浏览器实时三栏查包、搜索、复制 cURL 和下载 HAR。

### 实时改包（A 方案，二开新增）
* **独立「改包」页**：底部导航新增第 5 项，提供系统 CA 安装/移除、目标应用重启、改包代理启停、状态/拦截域名/计数/日志和测试请求。
* **规则改写**：按域名（精确或 `*.example.com` 通配）、方向（请求/响应正文）配置文本查找替换规则；规则可随时启用/停用/编辑/删除。
* **实现方式**：root 本地透明代理 + 系统 CA（zygote 挂载命名空间）+ `iptables` 按 UID 重定向 TCP 443，只对规则命中的域名做 TLS 终结与 **HTTP/1.1** 正文改写，其余 HTTPS 原样透传。
* **限制**：需要系统 CA，不再是免证书方案；SSL Pinning 域名、IPv6、HTTP/2/QUIC/WebSocket/gRPC 正文不支持；重启手机后需重装 CA。详见
  [图文教程](docs/REALTIME_REWRITE_TUTORIAL.md) 与 [验证记录](docs/VALIDATION.md)。

![实时改包运行中](docs/images/realtime-rewrite/04-running-after-test.png)

---

## 工作原理

```text
目标 App（Java Conscrypt / APK 内置 BoringSSL / 独立 .so）
        │  SSL_new / SSL_read(_ex) / SSL_write(_ex) / SSL_free
        ▼
[ 内核态 eBPF Uprobe ]
  ├── eCapture v2.11.0 ── 系统 TLS 探针与运行状态
  └── 自有 arm64 APK Uprobe（native/apk-uprobes）
        • 扫描目标 APK 未压缩 arm64 ELF 及 /proc/<pid>/maps
        • 通过 ZIP 数据偏移 + ELF PT_LOAD 偏移原地挂载，无需解包/修改 APK
        • perf buffer 输出带 PID / TID / UID / SSL* / generation / seq 的事件
        • 跨 CPU 序号重排后通过 stdout 流式输出
        ▼
[ Android 应用层（Kotlin + Jetpack Compose）]
  ├── TlsStreamParser ── 按连接与方向重组 HTTP/2（HPACK + stream）与 HTTP/1.1
  ├── CaptureController ── 增量缓存 + 批刷 UI，避免高流量重组卡顿
  ├── BodyPreview / Replay / HarExporter ── 解压预览、编辑重发与 HAR 1.2 导出
  └── WebInspectorServer ── 本地口令保护 HTTP 服务，提供电脑浏览器实时大屏面板
```

* 兼容无 `/sys/kernel/btf/vmlinux` 的 Android non-CO-RE 内核（已在 Linux 5.10 + KernelSU 真机验证）。
* 全部采集、解码、工具转换与导出均在本地设备完成，不上传任何明文流量。

---

## 快速开始

### 1. 下载安装
从 [本 fork 的 GitHub Releases](https://github.com/ShineTJKU/GuanLan/releases) 下载最新 `GuanLan-*-arm64-release.apk` 安装到已 Root（KernelSU / Magisk / APatch）的 `arm64` Android 9+ 设备。

### 2. 开始抓包
1. 打开 **GuanLan**，授予 Root 与通知权限。
2. 点击顶部应用胶囊选择目标应用，点击 **开始**。
3. 探针就绪后（若开启自动冷重启）会自动重新打开目标应用；正常操作即可在 GuanLan 列表查看明文请求。
4. 如需在电脑大屏分析，点击顶部电脑图标开启 **电脑大屏协同**，在电脑浏览器打开局域网链接或执行提示中的 `adb forward` 命令即可。

> 实时改包请确认 CA 安装后已重启 GuanLan 与目标应用，详见
> [docs/REALTIME_REWRITE_TUTORIAL.md](docs/REALTIME_REWRITE_TUTORIAL.md)。

---

## 本地构建与测试

环境要求：Android SDK 36、JDK 17 / 21；如需重新编译原生 Go / BPF 适配器，另需 Go 1.25+ 与带 BPF 后端的 `clang`。

```sh
# 1. 可选：重新编译原生 arm64 uprobe 适配器
native/apk-uprobes/build.sh

# 1b. 可选：重新编译实时改包代理（arm64 静态二进制，随后打包进 APK）
cd native/utap-mitm
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' \
  -o ../../app/src/main/jniLibs/arm64-v8a/libutapmitm.so .
cd ../..

# 2. 运行单元测试、Lint 并打包 APK
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease --console=plain

# 3. 安装并启动
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n dev.utap/.MainActivity
```

> 如需在 GitHub Actions 发版时使用自定义正式签名证书，在仓库 **Settings → Secrets and variables → Actions** 中配置 `UTAP_KEYSTORE_BASE64`、`UTAP_KEYSTORE_PASSWORD`、`UTAP_KEY_ALIAS`、`UTAP_KEY_PASSWORD` 即可（未配置时 Release 工作流会自动回退为默认签名以便直接安装）。

---

## Linux 4.19 arm64 实验性兼容

内核低于 5.5 时，arm64 设备会自动改用随 APK 打包的 `libutapcompat.so` 兼容桥
启动状态，并由 `libapkprobes` 通过“BPF 上报缓冲区元数据 + root 用户态从
`/proc/<pid>/mem` 读取明文”的方式继续采集；内核 5.5+ 仍使用内置 eCapture。
该路径只解决采集，不改变 uTap 的解析/展示逻辑；主动改写由另一条
**实时改包（A 方案）** 代理路径提供，见上文。
细节、验证数据和限制见 [docs/LINUX_4_19_COMPAT.md](docs/LINUX_4_19_COMPAT.md)。

---

## 远控安全测试（实验工具，不含在 APK UI 内）

针对“远控身份认证 / 防重放 / 访问控制”测试，当前 APK 的 uTap 捕获层在 HTTP/2 与
mTLS 场景下拿不到明文请求，原有 Replay 无法直接做字段篡改。本仓库在
[tools/remote-security](tools/remote-security/README.md) 提供了实验性命令行工具：

- **Frida TLS 明文观察**：挂系统 Conscrypt `SSL_write/SSL_read`，保留 App 自己的
  mTLS 客户端证书；
- **HTTP/2 请求提取**：从连接 preface 开始解 HPACK，取出 URL、请求头和请求体；
- **等长请求体字段篡改**：示例为把 `abilityName` 从“一键寻车”改为“测试寻车”，
  验证请求体完整性；
- **连接内请求注入**：复用 App 当前 mTLS/HTTP/2 连接追加一条请求，可选篡改 JWT
  签名（`jwt`）或伪造 `deviceId`（`deviceid`），不导出客户端私钥；
- **延迟旧请求体重放**：记录第一次点击的请求体，第二次点击时替换回去，用于观察
  旧命令是否会被防重放机制拒绝；
- **安全边界**：仅使用“一键寻车/闪灯”这一非破坏性动作，不触及车锁/车窗/后备箱
  等安全相关操作；原始 token、VIN、手机号等只在本地保存。

测试账号/测试车辆上的实测结论（详见测试记录）：

- **2.23 身份认证**：JWT 签名被篡改的请求返回 `HTTP 401 / errorCode 11005301 凭据无效`，
  原请求成功；但等长篡改显示字段 `abilityName` 后网关仍返回成功且车辆动作
  → 请求体完整性存在风险线索，安全关键字段与 T-Box 侧校验待复核。
- **2.24 防重放**：旧请求体（旧 `startTime`）在约 39 秒后仍被接受，两次业务成功、
  两条 `RCS003` 推送，现场听到两声 → 防重放测试未通过（整报文逐字节重放待复核）。
- **2.25 访问控制**：无客户端证书在 TLS 层被拒；伪造 `deviceId` 返回业务
  `code/statusCode 1002 系统异常`；角色/命令级越权未覆盖（仅单一测试账号）。

手机端仅需在测试 App 的爱车页点击红框处的 **一键寻车**：

![红框：点击一键寻车](docs/images/remote-security/01-tap-find-car.png)

> 注意：测试网关实测要求 **mTLS 客户端证书**，电脑上仅凭 Bearer JWT 无法重放请求；
> 因此所有有效测试都在 App 自己的 TLS 连接内完成。完整记录、步骤和限制见
> [docs/REMOTE_CONTROL_SECURITY_TEST.md](docs/REMOTE_CONTROL_SECURITY_TEST.md)。

---

## 已知边界

* 仅捕获已挂载公开 SSL API（`SSL_read / SSL_write / SSL_read_ex / SSL_write_ex`）的 TLS 明文，暂不覆盖 **QUIC / HTTP/3**、静态链接/剥离符号库（如部分 Cronet / Flutter 内置栈）、Go TLS 及独立隔离 UID 进程。
* 单次 SSL 调用最多捕获 192 KB（分 8 段），每方向正文保留上限 512 KB、原始帧 64 KB、解压上限 1 MB，内存保留上限 2,000 条 / 48 MB，触发截断会在记录中明确标注。
* 暂不支持 WebSocket 帧解码与 `CONNECT/101` 协议升级；部分 ROM 锁屏后台冻结策略可能导致熄屏期间接收暂停（本工具不修改全局 SELinux 或系统省电策略）。

详细验证记录见 [docs/VALIDATION.md](docs/VALIDATION.md)，交互设计说明见 [docs/INTERACTION.md](docs/INTERACTION.md)。

---

## 许可证

- 本二开仓库按 **MIT + NO CLAUDE License（MITNC-1.0）** 发布，许可证全文见
  [LICENSE](LICENSE)。`NC` 指 **No Claude**：禁止条款定义的 Excluded Party
  （Anthropic, PBC 及其关联方等）获得任何许可；其他使用者保留 MIT 风格权利。
- 上游 `zhengziyi0117/utap` 截至 2026-12-28 没有 LICENSE 文件，GitHub
  license 元数据为空；上游代码版权归原作者，再分发前请确认其授权。详见
  [NOTICE.md](NOTICE.md)。
