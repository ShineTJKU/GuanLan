# 0.2.0 真机验证

日期：2026-11-15。设备：Xiaomi 23046RP50C / liuqin，arm64-v8a，Android 17，Linux 5.10.237-Fuutao，KernelSU。没有 `/sys/kernel/btf/vmlinux`，使用 non-CO-RE。

最终构建 `assembleDebug / testDebugUnitTest / lintDebug` 成功，8 项测试通过，Lint 0 错误、10 个依赖版本更新提示。停止后状态回到 IDLE，并确认 eCapture 和 APK 探针进程全部退出；重启后继续捕获。

[最终真机界面：Bilibili 请求](screenshots/bilibili-real-device.png)。

## 已定位并修复

- 0.1.0 未携带 eCapture 二进制；0.2.0 随 APK 安装 v2.11.0 arm64，引擎在 nativeLibraryDir 中执行。
- 旧版 JSON 事件假设不适用于当前 eCapture；改为 eCaptureQ 官方 Protobuf WebSocket。
- 原来只匹配旧版 module ready 日志；现在同时等待探针 ready 和 WebSocket ready。
- 新版 WebSocket 要求 Origin；已补正确 Origin，修复 HTTP 403。
- 新版默认 Android 探针曾回退到旧版；按实际 Android 版本明确选择 boringssl_a_17。
- 当前设备无 BTF，自动使用 non-CO-RE。
- 原 Activity.onStop 会停止抓包；改为应用级控制器和前台服务。
- Bilibili 从 split_config.arm64_v8a.apk 直接映射自带 TLS 库，系统 Conscrypt 探针不覆盖；新增 ZIP/ELF 文件偏移适配器复用 eCapture 现有 BPF 程序。
- eBPF comm 是线程名；新增 Root procfs PID / UID 清单及 PackageManager 应用归属，不再将线程名作为应用名。

## 真实网络验证

`发送测试请求`仅通过 HttpsURLConnection 发出网络请求，没有直接创建记录。唯一标记在 eBPF 明文事件中重新被捕获，证明请求到事件的链路实际可用。

可复现验证（已安装 debug APK）：

```sh
python3 scripts/verify-device.py --serial <设备序列号> --background \
  --evidence docs/evidence/real-capture-background.json
```

此脚本通过受系统 DUMP 权限保护的 debug 入口操作会话，等待原生 ready，发送真实请求，检查模式为 ECAPTURE、唯一 GET 路径、HTTP 200 和 Example Domain 响应正文。证据仅保留测试进程的公共 example.com 流量。

## Bilibili

已安装应用：`com.bilibili.app.in` 6.8.0，UID 10311。

实际库：`split_config.arm64_v8a.apk!/lib/arm64-v8a/libssl.so`。

真机探针日志确认 4 个程序均在 8 个 CPU 上挂载：SSL_read 入口与返回偏移 `0x75341d8`，SSL_write 入口与返回偏移 `0x7534504`。

启动应用并下拉刷新后，快照包含 130 条 Bilibili 事件，其中 128 条识别为 HTTP/2；解析到 7 条 HTTP 200 和 1 条 HTTP 206 响应。可读请求包含：

- `POST api.bilibili.com/x/push/token`
- `POST cm.bilibili.com/cm/api/conversion/mobile/v2`

记录归属显示真实名称 `bilibili`、包名 `com.bilibili.app.in`、UID 10311 和系统应用图标。原始线程名独立保留。

最终安装版再次刷新，收到 70 条 Bilibili 事件（68 条 HTTP/2、6 条 HTTP 200）。本轮可读接口包括 `POST grpc.biliapi.net/bilibili.app.interface.v1.Search/DefaultWords`。汇总见 [最终 Bilibili 元数据证据](evidence/bilibili-final-summary.json)。

不保存 Bilibili 请求头、Cookie、用户标识或正文作为仓库证据；只保留汇总与不含 query 的接口路径。

## 限制

Bilibili 的后续 HPACK 动态表依赖、gRPC Protobuf 正文、跨事件分片未完整重组；对应记录显示协议帧和原始字节，不猜测域名。

当前小米系统在锁屏后会禁用唤醒锁并冻结事件接收，锁屏连续抓包测试未通过。切到桌面和 Bilibili 后的前台服务抓包已通过。


## 2026-11-15 · 0.3.0 连接重组与交互

### 自动检查
- `native/apk-uprobes/build.sh`：clang BPF 编译与 Go arm64 适配器构建通过。
- `:app:assembleDebug :app:testDebugUnitTest :app:lintDebug` 通过；23 项测试，0 失败 / 0 错误，lint 无错误。
- 新增覆盖：跨事件帧头、HEADERS + CONTINUATION、HPACK 跨 stream 动态表、连接隔离、中途开始、序号缺失、独立分片 preface、PUSH_PROMISE 目标流、HTTP/1 逐字节读取、chunked 分片、gzip / Brotli / gRPC / Protobuf / 解压上限、转换与 cURL 引号。

### 原生通道
- 自有 arm64 BPF 程序采集 PID、TID、UID、SSL 指针、生命周期、方向与顺序，避免依赖上游线程 UUID 作为连接身份。
- 本机内核拒绝大于上限的 per-CPU scratch map，并要求明确的长度掩码。调整为每段 24 KB、每调用最多 8 段，经过真机 verifier 校验并接收到真实字节。
- 挂载 SSL_new / SSL_free，扫描 APK 全部未压缩 arm64 ELF 及独立映射 `.so`，包含 `_ex` API；指定应用时预挂载其安装 APK，eCapture 与连接探针同时使用目标 UID。

### 真实流量
- 系统 HTTPS：后台访问 example.com 的随机标记请求、HTTP 200 和 Example Domain 正文均由 eBPF 捕获，按 HTTP/1 连接关联，证据 `docs/evidence/v3-self-background.json`，仅包含公开自检流量。
- Bilibili 第一次连接重组验证：130 条记录，其中 124 条 HTTP/2 关联请求与响应，响应原始正文 637,739 bytes。
- 指定 Bilibili 后，捕获的 2,000 条旧式事件 UID 全部为 10311，NetGuard 同时产生的自检请求未进入列表。该轮暴露出 HTTP/1 逐字节读取造成碎片刷屏的问题，随后增加 HTTP/1 重组。
- HTTP/1 修复后的新一轮：117 条报文，113 条 HTTP/2、4 条 HTTP/1.1；HTTP/2 全部关联请求与响应，全部属于目标 UID 10311，响应原始正文 1,468,395 bytes，未出现上下文警告。37 条响应展示 gRPC / Protobuf 字段预览。
- 对本轮真实响应发现的 Brotli 压缩增加支持；超出正文保留上限、解压失败仍明确标注，不伪造可读结果。
- 真机测试中还发现软键盘遮挡转换操作，已将工具操作固定在底部并在转换后收起键盘。

### 测试范围
- 自动操作为启动 / 重开 Bilibili、刷新和本地自检；没有发送聊天、评论或进行购买。
- 当前小米锁屏冻结问题未解决；本轮不宣称锁屏连续捕获。
- 不承诺 QUIC / HTTP/3、隐藏符号或静态 TLS 库、另一隔离 UID、无限正文、完整业务 Protobuf schema。
- 手动验收步骤在 `docs/MANUAL_TEST.md`；提醒方式和后续工作要求在根目录 `AGENTS.md`。

- 应用选择额外兼容检查：QUERY_ALL_PACKAGES 已授予，但当前系统/应用环境的 `getInstalledPackages` 与 `getInstalledApplications` 均仅返回自身（各 1 条）；按已知包名检查 Bilibili 的 INTERNET 权限返回 GRANTED。增加 Root `cmd package list packages -U` 后备，再使用 PackageManager 获取真实图标、名称、UID；没有修改全局应用可见性设置。

- 最终跨 CPU 顺序处理：按连接 / 方向的序号暂存并等待最多 250 ms，按各连接顺序归并输出；未知 TLS 片段合并到该连接与方向的一条记录，减少碎片刷屏。最终运行统计保存在 `docs/evidence/v3-bilibili-summary.json`，不包含 Cookie、token、完整查询参数或私人正文。
- 真机 UI 点击通过：工具页 JSON 格式化、Base64 编码（键盘展开时可点转换）；Root 后备应用选择；报文响应 JSON、Hex、Base64、连接及 stream 信息。

### 最终交付样本
- 最后一次受控抓取：146 条 Bilibili 报文，142 条 HTTP/2 + 4 条 HTTP/1.1；142 条 HTTP/2 全部关联请求与响应，HTTP 200 共 145 条，另 1 条 HTTP 301。
- 全部记录为目标 UID 10311；保留响应原始正文 1,643,742 bytes。36 条 gRPC 消息预览，21 条 Brotli 响应，Brotli 预览解压失败 0 条；该轮记录无解码上下文告警。正文保留上限仍按截断字段标记，不宣称无限正文。
- 停止后 `ps` 检查 eCapture 与连接适配器均退出。23 项单元测试通过，lint 0 错误、10 条依赖/工具链更新提示。
- 最终独立排除验证：Bilibili 目标 UID 模式下，NetGuard 实际 HTTPS 返回 200；检查 146 条保留记录（未触及 2,000 条上限），全部 UID 10311，无 NetGuard 或随机标记自检请求。证据 `docs/evidence/v3-uid-filter.json`。
- 最新 APK 已覆盖安装为 0.3.0。交付时停止采集并保留已抓取报文，真机详情显示 HTTP/2 + Brotli JSON 响应。截图 `docs/screenshots/v3-http2-brotli-response.png` 仅为公开报时接口，未包含请求 Cookie / token。


## 2026-11-16 · 0.4.0 当前状态

- `:app:assembleDebug :app:testDebugUnitTest :app:lintDebug` 通过，35 项测试，0 失败。新增覆盖域名边界 / IDN / 端口规范化、组合筛选、正文类型识别、charset/BOM、表单重复值、Multipart、XML 外部实体拒绝、JSON Lines 和 SSE。
- 0.4.0 初次安装的真实 Bilibili 抓取：118 条记录，15 个域名，115 条 HTTP/2、3 条 HTTP/1.1，响应包含 JSON、gRPC、HTML、文本、AVIF 图片；仅汇总统计，不上传原始报文。
- 本地 HTTPS 回归服务器及 debug 请求入口已实现，但十种响应的真机端到端回归尚未完成；应用私有证书写入步骤未成功，随后设备断开。服务器已停止；未修改系统 CA、全局信任或省电设置。
- 最新预览 / 域名组合交互、图片解码、HTML/SVG 离线渲染及筛选结果导出仍待真机验收。不得将单元测试视为这些交互已通过。


## 2026-11-28 · 0.5.0 交互减负、性能与协同升级

### 自动检查
- `:app:assembleDebug :app:testDebugUnitTest :app:lintDebug` 通过，0 编译警告，0 lint 错误。
- 新增单元测试覆盖：
  - `TlsStreamParserTest.recordsDurationAndRetainsLargeBodiesUpTo512KB`：HTTP/2 真实耗时 `durationMs` 计算及 120 KB 大正文无截断完整保留（上限由 64 KB 升至 512 KB，解压上限由 256 KB 升至 1 MB）。
  - `HarExporterTest`：标准 HAR 1.2 输出、HTTP/2 伪头过滤、查询参数、文本与图片 Base64 编码。
  - `WebInspectorServerTest`：6 位随机口令鉴权（未授权 401）、`/health`、`/api/packets`、`/api/packet`（含 cURL）、`/api/har` 下载与 `POST /api/clear`。
  - `PacketReplayTest`：从捕获报文提取可重放请求、过滤伪头/逐跳头，以及向本地回环服务真实发送 POST 并校验响应与非法协议拦截。

### 未通过 / 待真机验收项
- 当前 `adb devices` 未检测到已连接真机，以下真机交互与 Root 行为尚未在真机上完成端到端验收：
  - 一键冷重启目标应用（`am force-stop` + 拉起）与「就绪后自动冷重启」链路；
  - 手机端开启「电脑大屏协同（Web Inspector）」后经局域网 Wi-Fi 与 `adb forward` 在电脑浏览器实时查包与下载 HAR；
  - 通知栏实时条数更新与「清空」快捷操作、高流量下的批刷流畅度与详情页编辑重发真实外网接口。


## 2026-11-29 · Material 3（莫奈取色 / 图标 / 分析合并）、HTTP/2 采集修复与 OkHttp 重发升级

### 自动验证
- **原生 eBPF 适配器**：使用 NDK clang + Go arm64 重新构建 [tls_bpf.o](file:///Users/ziyizheng/Other/vibe/utap/native/apk-uprobes/tls_bpf.o) 与 [libapkprobes.so](file:///Users/ziyizheng/Other/vibe/utap/app/src/main/jniLibs/arm64-v8a/libapkprobes.so) 通过（`0` CO-RE 重定位，最大直接栈偏移 `104` 字节，`go vet ./...` 通过）。新增 `SSL_set_tlsext_host_name` / `SSL_ctrl` SNI 事件、`--libdir` 预挂载与启动期 250ms 快速轮询。
- **全量构建 / 单测 / Lint**：`:app:clean :app:assembleDebug :app:testDebugUnitTest :app:lintDebug` 全部通过；71 项 JUnit 单元测试 0 失败、0 跳过；Kotlin/Compose 0 编译警告；Lint 0 错误、9 条警告（均为既有依赖版本更新提示，已消除 `mipmap-anydpi-v26` 冗余目录警告）。
- **测试覆盖新增**：
  - HTTP/2：`ALTSVC` / `ORIGIN` / `PRIORITY_UPDATE` 及未知扩展帧跳过不破坏 HPACK、24 字节独立 preface、对向 `SETTINGS_HEADER_TABLE_SIZE` / `SETTINGS_MAX_FRAME_SIZE` 同步、活跃连接访问序 LRU 保活、连接中途部分 HPACK 静态/字面量头解码（不跨连接猜测）、`host` 头与同连接 TLS SNI 回退。
  - OkHttp 重发：文本与 Base64 二进制/Protobuf 字节模式、解压后剥离 `Content-Encoding` 与 HTTP/2 逐跳头、`:scheme: http`、强制 HTTP/1.1 与自动 H2/H1 协议切换、重定向开关、本地 TLS 1.3 回环验证与 cURL 导出。
  - 外观与分析合并：包名/应用名精确筛选、合并分析页统计口径（HTTP/2 占比、耗时均值、异常去重、响应优先类型分组）与筛选状态恢复；WCAG AA 对比度校核（回退配色最低 4.99:1，动态配色语义前景色最低 5.47:1）。

### 未通过 / 待真机验收项
- 当前多次检查 `adb devices` 均无已连接设备，以下项目尚未在真机完成端到端验收：
  - Linux 5.10 真机 eBPF verifier 加载新版 `tls_bpf.o`（含 `SSL_set_tlsext_host_name` / `SSL_ctrl` SNI 探针）及真实目标应用 HTTP/2 采集效果（确认「未知目标」明显收敛）；
  - Android 12+ 壁纸变更时的莫奈动态取色与 Android 13+ 桌面主题图标（`<monochrome>`）渲染效果；
  - 合并后的「分析」页在手机/平板宽屏下的双栏布局、点击条目跳转筛选与 OkHttp 界面编辑/新建重发真实外网接口。

## 2026-11-29 · 0.6.1 抓包实况通知

- `:app:testDebugUnitTest :app:lintDebug :app:assembleRelease :app:assembleDebug` 全部通过。77 项单测全部通过，0 跳过，0 编译警告。Lint 0 错误，仅有 9 条依赖版本提示。
- 新增 6 项 JVM 测试覆盖默认关闭自动冷重启、厂商识别、胶囊计数边界、HyperOS 模板与 JSON 转义、挂载提示，以及条数不变时的字节摘要。
- 本机 API 36.0 SDK 支持 `setShortCriticalText`。抓包服务使用标准 `android.requestPromotedOngoing` extra 请求提升。HyperOS 同时发送 `param_v2.param_island` 与图标，Flyme 同时发送胶囊参数。[Android Live Updates](https://developer.android.com/develop/ui/views/notifications/live-update) · [小米超级岛开发指南](https://dev.mi.com/xiaomihyperos/documentation/detail?pId=2131)
- 两个 APK 均已核对版本 `0.6.1 (7)`、实况通知权限和启动图标的 `monochrome` 图层。`apksigner verify` 均通过，本地 Release 使用项目回退的 Android Debug 证书。测试提醒广播仅存在于 Debug 包。
- `adb devices` 设备列表为空，未安装或发声。待真机确认默认启动行为、实况授权状态刷新、各厂商实际升岛与撤岛、静音计时及统计更新，以及桌面莫奈图标效果。

## 2026-11-30 · 0.6.2 抓包页交互

- 指定的 `:app:testDebugUnitTest :app:lintDebug :app:assembleRelease :app:assembleDebug` 全部通过。79 项单测通过，0 失败、0 跳过。新增两项验证域名归并、组内顺序、最近请求排序，以及筛选后的组总字节和异常标记。
- Kotlin / Compose 编译警告为 0。Lint 为 0 错误、9 条既有版本提示，其中 8 条为依赖更新、1 条为 Gradle 更新。
- Debug 和 Release APK 均已核对为 `0.6.2 (8)`，签名校验通过。本地 Release 使用项目回退的 Android Debug 证书。测试提醒广播仅见于 Debug 清单。
- `adb devices -l` 设备列表为空，未安装或发声。顶栏选应用、悬浮按钮启停真实抓包、域名展开、长按触感与菜单操作仍待真机验收。

## 2026-12-03 · 0.7.0 对标 ProxyPin 全面能力与 UI 升级（Milestone 1–4，不含在线改包）

### 自动验证
- **全量构建 / 单测 / Lint**：`./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleRelease :app:assembleDebug --console=plain` 全部通过；**162 项 JUnit 单元测试全部通过**（0 失败、0 跳过，较 0.6.2 的 79 项新增 83 项）；Lint 与 Release `lintVitalRelease` 均 **0 错误、9 条既有依赖版本提示**（0 新增警告）。Debug (`73 MB`) 与 Release (`55 MB`) APK 均已核对为 `0.7.0 (9)`，确认 Release 清单不含任何 debug/test 广播入口。
- **新增核心模块与单元测试覆盖**：
  - **Milestone 1（数据持久化与抓包列表体验）**：`HarImporter`（HAR 1.2 / uTap JSON / 收藏 JSON 双向导入）、`CaptureHistoryStore`（原子落盘历史会话与 7 天 / 30 天 / 永久自动归档清理）、`FavoritesStore`（收藏夹与 JSON 导入导出）、`HighlightRules`（5 色关键词/正则高亮 + 单行标色 + 已读变灰）、`RequestFilter`（正则/大小写/耗时与状态码区间）；Compose UI 新增「全部请求 / 域名列表」双击回顶分段切换、HTTP 方法彩色徽章、响应类型标签、异步缓存图片缩略图、多选批量导出/删除与 AMOLED 纯黑模式。
  - **Milestone 2（Inspector 详情、Diff 与自动解密）**：`CookieParser`（结构化 `Cookie` / `Set-Cookie` 独立 Tab）、`CodeGenerator`（cURL / Python `requests` / JS `fetch` / Kotlin `OkHttp` / Raw HTTP）、`TextDiff`（LCS 逐行对比，用于列表双包 Diff、Replay 原包响应 Diff 与工具箱文本 Diff）、`RequestCrypto`（纯查看层 AES-128/192/256 CBC/ECB/GCM、PKCS7/ZeroPadding、前缀 IV 与 JSON 字段路径自动解密，不改包）；详情页支持上下跳转/正则查找、自动换行、系统分享、单条 HAR 导出与正文附件另存。
  - **Milestone 3（分组工具箱、Composer 升级与画中画）**：`CurlParser`（剪贴板自动识别导入 cURL）、`ToolboxEngine`（分组 12 项工具：HTTP 构造器、真实 OkHttp WebSocket 收发客户端、定时重放任务、链式编解码、文本 Diff、AES、Hash/HMAC、JWT、时间戳、正则测试、Unicode、二维码生成）、`ReplayScheduler`（可暂停/恢复/取消的批量定时重放）、Composer URL↔Query Params 双向同步与表单键值编辑，以及 Android PiP 实时抓包悬浮小窗（兼容 API 31+ `setAutoEnterEnabled` 与 `setSourceRectHint`）。
  - **Milestone 4（WebSocket 旁路帧解码、Root 非 MITM 域名拦截与 Web Inspector 2.0）**：`WebSocketFrameParser` + `TlsStreamParser`（HTTP `101 Upgrade: websocket` 后 RFC 6455 双向帧解码与详情时间线 Tab）、`DomainBlockManager`（独立 `UTAP_BLOCK` iptables/ip6tables 链，按目标 UID 作用域、强制豁免回环与私有局域网段、停止抓包自动清理）、`QrCodeEncoder`（纯 Kotlin ISO/IEC 18004 V1–V10 ECC-M 二维码，12 组参考矩阵 SHA-256 校验通过）与 Web Inspector 2.0（筛选导出 HAR/JSON、浏览器端触发重发、多语言代码/Cookies/WebSocket 展示与局域网扫码直连）。

### 未通过 / 待真机验收项
- 本轮多次检查 `adb devices -l` 均无已连接设备，未安装 APK 也未触发测试提醒发声。以下交互与 Root/内核行为需连接真机后实测验收：
  - 真实目标应用 eBPF 捕获下验证 HTTP `101` 升级后的 WebSocket 双向明文帧解码与时间线展示；
  - Root 环境下开启「域名拦截屏蔽」验证 `UTAP_BLOCK` 链对目标 UID 生效及停止抓包/关闭开关后彻底清理；
  - 抓包列表双 Tab、图片缩略图、5 色高亮/多选 Diff、AMOLED 纯黑模式与 Android 画中画（PiP）自动/手动切换；
  - 历史会话保存/回看、导入外部 `.har`（含 ProxyPin / Chrome 导出）、收藏夹与 AES 自动解密规则实测；
  - 电脑大屏协同扫码直连与网页端筛选导出 HAR / 远程重发。

## 2026-12-28 · Linux 4.19 arm64 兼容采集（实验性）

### 实现范围
- 新增 `libutapcompat.so` 兼容桥与内核版本自动选择；`>= 5.5` 保持 eCapture。
- `libapkprobes` 改为上报缓冲区元数据，由 root 用户态通过 `/proc/<pid>/mem`
  读取明文和 SNI；不再依赖 4.19 不支持的 `bpf_probe_read_user` 语义。
- 新增 `KernelCompatTest`，覆盖 4.19/5.4/5.5/5.10/6.6/7.x 与未知版本。

### 真机验证（Xiaomi Mi 10 `umi`，Android 13，Linux 4.19.157 aarch64，Magisk 31.1）
- CI：GitHub Actions run `52253553591`（commit `3caa7eb`）通过 native helper 构建、
  兼容桥构建、JUnit 单测、lint、Debug/Release APK 打包与 artifact 上传。
- 将上述 CI 产出的 Release APK 在彻底卸载旧签名版本后安装到设备，并保持
  `binary=bundled` 默认配置：4.19 自动选中 `libutapcompat.so`，启动的进程为
  `libutapcompat.so` 与 `libapkprobes.so`，未手动替换 helper 或指定自定义路径。
- 自动路径下再次抓包 12 秒：界面显示 **130 条 / 388.7 KB**，包含 HTTP/1
  `200` 响应与 HTTP/2 流；同时验证 Magisk 新 UID `10273` 策略为
  `policy=2, logging=1, notification=0`，界面未再出现超级用户提示。
- 原生探针成功加载并挂载系统 Conscrypt 的 SSL 入口，输出
  `APK_PROBES_READY`；目标应用 UID 已脱敏。
- 独立探针 12 秒抓取 373 个 TLS 事件，全部有非空明文，HTTP/1 与 HTTP/2
  数据可被解析；完整样本仅保留在本地，不提交敏感正文。
- uTap 界面显示 85 条 / 87.9 KB 真实记录，包含 HTTP/1 `200` 响应、
  HTTP/2 流和少量 BIN 明文。未修改 helper 的对照实验 127 个事件全部为空，
  从而定位到 4.19 arm64 用户内存 read helper 的限制。

### 限制 / 未覆盖
- `SSL_read_ex` / `SSL_write_ex` 的计数指针路径未启用（跳过而不伪造）。
- 用户态读缓冲存在竞态；SNI 可能缺失；依赖 root 与 `/proc/<pid>/mem` 权限。
- 主动改写、decerter 类代理集成不在本次改动内；4.19 上尚无可直接运行的
  cgroup 重定向 + 会话密钥改写方案。

## 2026-12-28 · 实时改包（A 方案）与电脑大屏协同真机验证

### 实现范围
- 新增 `native/utap-mitm`（Go）本地透明代理，随 APK 打包为
  `libutapmitm.so`：本地 ECDSA CA、按 SNI 的 TLS 终结、HTTP/1.1 正文改写、
  iptables owner 重定向、QUIC 阻断与完整清理。
- 新增 `RewriteManager`（`app/src/main/java/dev/utap/data/Rewrite.kt`）与
  `RewriteScreen`（`.../ui/RewriteScreen.kt`），底部导航新增第 5 项
  **改包**；支持系统 CA 安装/移除、规则增删改/启停、目标应用重启、代理
  启停、状态/日志查看和测试请求。
- 新增 `RewriteRuleTest` 覆盖规则编解码、非法数据丢弃与有效性校验；
  CI 新增 arm64 代理构建步骤。
- 最终代码 commit `b0e4d84`，CI run
  [`52264725051`](https://github.com/ShineTJKU/GuanLan/actions/runs/52264725051)
  通过代理构建、JUnit、lint、Debug/Release APK 打包与 artifact 上传。

### 真机端到端验证
设备：Xiaomi Mi 10 `umi`，Android 13（API 33），Linux 4.19.157 aarch64，
Magisk 31.1。目标应用 UID 已脱敏；uTap UID 每次完整卸载重装会变化（公开版不列出具体 UID）。

- 最终 CI Release APK 完整卸载后安装，`adbd` 侧确认版本 `0.7.0`；Magisk
  对新 UID 写入 `policy=2, logging=1, notification=0`，未再出现超级用户弹窗。
- 在 UI 中点击 **安装系统 CA** 成功：状态变为「系统 CA 已安装」，生成
  `ca-installed.json`，`zygotes` 包含 `914`、`915`、`3289`。重启 uTap 后
  UI 仍显示 CA 已安装。
- 通过 UI 的 **添加示例规则（example.com）** 保存响应改写规则
  （`Example Domain` → `uTap 实时改包成功`）；点击 **启动改包** 后 UI 显示
  「改包代理运行中 / 运行中」与拦截域名 `example.com`。
- 点击 **发送测试请求**，真实请求 `https://example.com/` 返回 **HTTP 200**，
  正文 `<title>` 已变为 `uTap 实时改包成功`；UI 显示
  **已处理 1 个请求 · 已改写 1 次**。同时代理状态文件为
  `running=true, uids=[<目标应用 UID>,<uTap UID>], requests=1, rewrites=1,
  interceptHosts=["example.com"], lastError=""`，`iptables -t nat -S OUTPUT`
  包含对应 UID 的 `UTAP_MITM` 跳转。
- 点击 **重启目标应用** 成功冷启动目标应用（进程 PID 变更、Activity 回到
  前台）；随后点击 **停止改包**，状态回到未启动：
  `iptables -t nat -S OUTPUT` 只剩系统 `wmsctrl_nat_OUTPUT`，无
  `libutapmitm.so` 进程，状态文件 `running=false, pid=0`（保留累计计数）。
- 同一最终构建上再次验证清理与重装路径：UI「移除系统 CA」后状态变为
  **系统 CA 未安装**；再点「安装系统 CA」恢复 **系统 CA 已安装**；重启 uTap
  后再次启动代理并发送测试请求，仍返回 HTTP 200 且标题被改写为
  `uTap 实时改包成功`；随后停止代理，`iptables` 与代理进程再次清理干净。
  之后点「重启目标应用」成功将其冷启动。
- 规则编辑对话框在早期同代码构建中打开检查过；删除按钮、代理日志弹窗未在
  最终构建逐一操作验证。Web Inspector 与大屏协同另见下节。

截图与逐步教程见 [docs/REALTIME_REWRITE_TUTORIAL.md](REALTIME_REWRITE_TUTORIAL.md)。

### 验证中发现并修复的问题
1. **Android `/proc` 对跨 UID 隐藏**：初始用
   `File("/proc/$pid").exists()` 判断 root 代理是否存活，app 看不到 root
   进程，导致 UI 误判未运行。改为在 app 进程调用 `Os.kill(pid, 0)`，用
   `EPERM`（进程存在）与 `ESRCH`（不存在）区分；commit `dc8f37c`。
2. **app 挂载命名空间残留旧 CA bind-mount**：在 app 内移除 CA 再安装时，
   删除合并目录后 app 所在挂载命名空间中的 `/system/etc/security/cacerts`
   指向已删除目录，root 操作报
   `readdirent /system/etc/security/cacerts: no such file or directory`。
   修复方式：CA 安装/移除、代理启停、iptables 清理、目标应用重启等 root
   操作统一通过 `nsenter -t 1 -m --` 在 init 挂载命名空间执行；代理进程
   本身也从该命名空间启动；commit `b0e4d84`。
3. 早期 Kotlin 编译错误（`UiState` 包名导入）由 CI run `52260533786`
   捕获并修复；之后 run `52260817712`、`52262661751` 均通过。

### 已知限制 / 未覆盖
- 本次实际改写验证使用 `example.com` 与 uTap 自身测试请求（UID 10276 的
  iptables owner 重定向 + 系统 CA 信任）；目标应用 UID 的跳转已安装，
  **未对目标应用线上车控业务做真实正文改写**，以避免影响真实业务。
- 当前只拦截/改写 HTTP/1.1；HTTP/2、WebSocket、gRPC 不改写，QUIC 被阻断以
  回退 TCP；SSL Pinning 域名会失败；不支持 IPv6 透明重定向。
- 系统 CA 仅注入当前开机的 zygote 挂载命名空间，重启后失效；必须重启 uTap
  与目标应用使 CA 生效；移除 CA 后旧进程仍需重启。
- 需要 root（实测 Magisk 31.1）与设备上的 `nsenter`；非 Magisk root 方案
  未验证。
- CI 未配置固定 release keystore 时使用该 run 临时 debug 签名，不同 run
  的 Release APK 签名不同，不能直接 `adb install -r` 覆盖；生产分发应配置
  `UTAP_KEYSTORE_*` secrets。

### 电脑大屏协同（Web Inspector）
同一最终构建上验证：
- 从抓包页顶部打开「电脑大屏协同」并点击 **开启协同**，手机端状态变为开启，
  显示访问口令、端口 `8899` 与局域网地址。
- 手机端启动真实抓包，12 秒抓到 117 条 / 237.0 KB 目标应用流量（随后增长到
  151 条 / 275.1 KB）；`/api/status` 返回 `status=RUNNING`、目标
  `目标应用包名（已脱敏）`、捕获库列表与统计；`/api/packets?limit=800` 返回
  `total=127`，均为真实采集记录。
- PC 侧执行 `adb forward tcp:8899 tcp:8899` 后：
  - `GET /health` → `200 {"ok":true,"app":"uTap"}`；
  - 不带口令 `GET /` → `401` 并返回「uTap 电脑协同面板」登录页；
  - `GET /?token=...` → `200`，约 15.7 KB 的 `uTap Inspector` 页面；
  - 带 `X-uTap-Token` 的 `/api/status`、`/api/packets` 均 `200`。
- 使用本机 Edge 无头浏览器实际加载 `/?token=...` 并截图，页面正常渲染
  `uTap Inspector`，表格显示 129 条实时记录；截图保存在
  [docs/images/web-inspector/web-dashboard.png](images/web-inspector/web-dashboard.png)。
- 测试 PC 直接访问手机局域网地址 `<phone-lan-ip>:8899` 返回连接失败（PC 与
  手机不在可互通的局域网/存在隔离）；UI 提供的 USB `adb forward` 路线工作
  正常。因此「局域网扫码直连」在本机网络条件下未验证，代码路径本身未报错。
- 验证后在 UI 中关闭协同开关并移除 `adb forward`，手机端无监听中的 8899
  服务（仅剩 TIME_WAIT 连接）；抓包也通过 UI 停止，遗留的旧版本 root helper
  进程已清理。

## 2026-12-28 · GuanLan 0.8.0 品牌 / 图标更新与隐私脱敏验证

### 变更范围
- 项目与 GitHub 仓库更名为 **GuanLan（观澜）**；Android 应用显示名改为
  `GuanLan`，`versionCode=10`、`versionName=0.8.0`；`applicationId` 保持
  `dev.utap` 不变，以避免破坏数据/root 路径与升级兼容性。
- 新增自适应图标、单色主题图标、旧版回退图标与应用内白色标记：深海军蓝底 +
  镜头圆环 + 双层青色波纹 + 金色观察点；删除原先按系统壁纸取色的 v31 覆盖，
  保证各版本图标一致。
- 应用内主标题/通知实况/改包提示/示例规则替换文案/Web Inspector 品牌与标题
  同步改为 GuanLan；HAR 导出 creator 更新为 GuanLan，并能兼容导入旧 uTap HAR；
  Replay 默认 User-Agent 更新为 GuanLan-Replay。协议头 `X-uTap-Token` 为兼容
  既有客户端暂保留原名。
- 顶部 README 重写为优势导向，并在 GitHub About 中列出核心优势。

### 构建与真机验证
- 代码 commit `f3482ae`，CI run
  [`52274095011`](https://github.com/ShineTJKU/GuanLan/actions/runs/52274095011)
  通过代理/兼容桥构建、JUnit、lint、Debug/Release APK 打包与 artifact 上传。
- 在 Mi 10 上完整卸载旧签名包后安装 0.8.0 Release APK（UID 10277）；
  Magisk policy 为 `policy=2, logging=1, notification=0`，未重新开启超级用户
  提示。MIUI「应用信息」页显示 **GuanLan / 版本 0.8.0** 与新图标，见
  [docs/images/branding/guanlan-app-info.png](images/branding/guanlan-app-info.png)。
- 在该构建上重新完成实时改包端到端验证：通过 UI 安装系统 CA（指纹
  `09:6D:59:B6:66:AD:6D:48`，三个 zygote 进程均挂载成功）→ 重启 GuanLan →
  添加示例规则（`Example Domain` → `GuanLan 实时改包成功`）→ 启动改包 →
  发送 `https://example.com/` 测试请求，返回 **HTTP 200** 且响应标题实际变为
  `GuanLan 实时改包成功`；UI 计数 **已处理 1 个请求 · 已改写 1 次**。随后停止
  代理，`iptables` 恢复为仅系统链、无 `libutapmitm.so` 进程，状态文件为
  `running=false, pid=0`（保留计数）。
- 同一构建上重新验证电脑大屏协同：`/health` → `200 {"ok":true,"app":"GuanLan"}`；
  无口令 `/` → `401`，登录页标题为「GuanLan 电脑协同面板」；带口令页面 →
  `200`、`GuanLan Inspector`（15681 bytes）；`/api/status` 与
  `/api/packets?limit=800` 正常返回（126 条 / 247082 B），Edge 无头浏览器渲染
  126 条记录后截图；关闭协同并移除 `adb forward`，无监听残留。测试 PC 在此
  次网络环境（手机 4G）同样无法直连局域网地址，仍以 USB `adb forward` 路线
  验证通过。

### 隐私脱敏
- 公开截图 `docs/images/realtime-rewrite/{01,04,06}-*.png` 中状态卡的目标应用
  行已用马赛克覆盖；`docs/images/web-inspector/web-dashboard.png` 中目标应用
  名称与内部接口域名已打码。
- README、教程、验证记录与证据 JSON 中的目标应用名称、包名、目标 UID 及内部
  域名均已移除/替换为占位描述；完整原始证据仅保存在本地，不提交。
- **历史提示**：本次脱敏覆盖当前 `main` 的最新文件；更早的 Git 提交中仍可能
  保留脱敏前的文件版本。如需彻底清除历史，需要重写仓库历史并强制推送。
