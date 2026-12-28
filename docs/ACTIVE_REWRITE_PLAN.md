# 主动改写 / 拦截代理与 uTap 的结合评估

日期：2026-12-28。状态：**只完成研究与设计，尚未实现主动改写**。

## 已有能力

`feat/linux-4.19-compat` 已让 uTap 在 Linux 4.19 arm64 上采集真实明文：

- uTap 自己的 `libapkprobes` uprobe 采样 `SSL_read/SSL_write` 元数据；
- root helper 从 `/proc/<pid>/mem` 取明文，写入原有 JSON 事件通道；
- `libutapcompat.so` 只负责代替 eCapture 提供 uTap 需要的启动/WebSocket
  就绪状态，不产生、不伪造抓包数据。

这是**旁路观察**：数据已经由 libssl 解密到应用缓冲区，helper 在其后读取，
不会改变应用或网络看到的内容。主动改写必须在应用消费明文之前、或在网络
传输路径上拦截并重新封装。

## decerter 的能力边界（已核对源码/文档）

- 仓库：`decerter/decerter`，AGPL-3.0，Go 1.26。
- 架构：cgroup v2 socket 钩子（connect/sendmsg）把选中进程的 TCP/UDP 重定向
  到本地 `lo` 代理；同时 uprobe 从应用 TLS 库提取会话密钥。代理用会话密钥
  解密记录、应用改写规则，再用同一会话密钥和新序列号重新加密。这样不需要
  CA，保留服务器真证书，支持 HTTP/1.1 与 HTTP/2 的头/正文改写、HPACK 重建
  与流控。
- 代码量（本次提取的源码）：`internal/proxy` 22 个 Go 文件约 7455 行，
  `internal/api` 13 个文件约 4414 行，另有 BPF 对象、协议生成物与测试。
- 运行前提：Linux 6.6+（Android 15+ / GKI 6.6+），启用 BTF / cgroup v2；
  Android 上 Conscrypt 偏移只支持 15–17；官方只测试了 emulator，真机标注为
  experimental。
- uTap 设备是 Linux 4.19.157 / Android 13。4.19 既没有 decerter 所需的
  cgroup/BPF 能力，也没有它支持的 Conscrypt 偏移；不能直接运行其二进制。

## 4.19 上可行的候选方案

### A. 本地 CA + 透明/显式代理（留在当前手机）

在 uTap fork 中增加一个可选“改写代理”后端：

1. 用 root 的 iptables owner 匹配把目标 UID 的 TCP 443 重定向到本地代理，
   或通过显式代理设置引导流量；
2. 生成/安装专用 CA，代理按 SNI 动态签发证书并终结 TLS；
3. 代理解析 HTTP/1.1 与 HTTP/2，应用与 decerter 类似的规则后再转发到真实
   服务器。

优点：不依赖 5.5+ / 6.6+ 内核，能在这台 4.19 设备上工作；可以复用 uTap 的
应用选择、历史、HAR/UI。代价：需要系统 CA 与连接重定向；不再“免证书”；
对 SSL Pinning 应用无效；iptables/CA 改动必须在停止时完整恢复。代理本身
（HTTP/2 HPACK、流控、重组、TLS 终结）是数千行量级的新代码，不能当成
几行补丁。

### B. 在受支持设备/Android 15+ 上集成 decerter（保留免证书）

uTap fork 作为 UI/控制面，decerter 作为独立 root 原生二进制随 APK 打包：

- 在 Android 15+ / kernel 6.6+ 设备上，通过 su 启动 `decerter` 的
  `run --intercept --api-socket ...`，uTap 通过其本地控制 API 提交规则、
  hold/编辑请求/响应并读取 flows；uTap 仍可选自己的 eBPF 采集页做旁路对照。
- 需要新建适配层（启动/停止、API 客户端、规则编辑与展示、超时/恢复）；
  decerter 的 AGPL-3.0 分发义务必须在 fork 中明确遵守，不能直接拷贝进
  无兼容许可的代码而删除其许可与来源。
- 这是获得 decerter 同类无 CA 改写能力的最短路径，但需要一台受支持的设备
  或 Android 15 模拟器做真实端到端验证；当前 Mi 10 不能作为验证目标。

### C. 在 4.19 上重写 decerter 的 eBPF 路径

用本次“BPF 元数据 + `/proc/<pid>/mem`”替代其密钥 uprobe，用 iptables
替代 cgroup socket 重定向，再把 decerter 的代理状态机移植出来。技术上并非
绝对不可能，但要同时处理：

- TLS 会话密钥在握手过程中的同步传递（当前 helper 的异步 procfs 读取不足）；
- 每条 TCP 流的透明重定向与原目标恢复、IPv4/IPv6；
- BoringSSL 内部状态偏移与 Android 13 适配；
- HTTP/2 HPACK/流控/重组与重加密的完整状态机。

这是高风险的长期移植，不建议作为本次原型路线。

### D. ptrace/注入 hook（Frida 等）

可在 4.19 root 设备上 hook SSL_read/SSL_write 做同步改写，但侵入目标进程，
易触发反调试/稳定性问题，也不属于 decerter 风格代理；不推荐集成进 uTap。

## 建议

- 若目标必须是**当前 Mi 10（4.19）**：选 A，先实现一个最小、可恢复的
  CA 代理 + 单条响应改写规则，并明确不再承诺免证书。
- 若目标是**验证 decerter 同类无 CA 主动改写**：选 B，在 Android 15+ /
  6.6+ 设备或模拟器上做 uTap 控制面集成。
- 当前任务已完成采集兼容；主动改写未在设备上实现，也没有伪造“已改写”的
  状态。下一步需要先确认 A/B 的取舍与可用设备，再进入实现。
