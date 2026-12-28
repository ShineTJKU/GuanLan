# Linux 4.19 arm64 兼容实现

## 背景

uTap 0.7.0 的 Kotlin/Compose 层只消费 `libapkprobes` 的原生事件；内置
eCapture 主要提供引擎启动状态和 `--ecaptureq` WebSocket 就绪信号。eCapture
arm64 构建对内核版本有 5.5 下限，因此 Linux 4.19 设备会在启动阶段退出：

```text
Error: the Linux/Android kernel version 4.19.157 (aarch64) is not supported; require 5.5.0 or newer
```

本分支不修改内核，也不伪造抓包结果，而是把 4.19 真正可用的采集路径接到
uTap：

1. 内核 `< 5.5` 时自动选择兼容桥 `libutapcompat.so`，代替内置 eCapture 的
   启动器/WebSocket 角色。兼容桥不发任何事件。
2. 真正的事件来自 `libapkprobes` 自有的 uprobe。4.19 arm64 的
   `bpf_probe_read` / `bpf_probe_read_str` 无法读用户缓冲；因此 BPF 只向
   perf event 写入元数据（PID、SSL*、sequence、原始长度和缓冲区地址）。
3. root 用户态 helper 通过 `/proc/<pid>/mem` 读取目标进程的缓冲区，恢复明文
   和 SNI 后继续输出原有 JSON 事件格式。uTap 的 TLS 流解析、HTTP/1.1 /
   HTTP/2 重组和界面逻辑保持不变。
4. 内核 `>= 5.5` 仍使用上游内置 eCapture 路径。

## 改动文件

- `native/apk-uprobes/bpf/tls.c`
  - perf event 仅包含 72 字节头部加 8 字节 `buf` 地址，输出长度为 80。
  - `leave_read` / `leave_write` 不再调用 `bpf_probe_read_user`，只上报元数据。
  - `sni_event` 仅上报 `SSL_set_tlsext_host_name` / `SSL_ctrl` 的字符串地址。
- `native/apk-uprobes/main.go`
  - `readEvents` 解析元数据，并用 `/proc/<pid>/mem` 读取目标缓冲区。
  - 读取 SNI 字符串并去除 NUL。
- `native/apk-uprobes/tls_bpf.o`
  - 用带 BPF 后端的 clang 对上述 C 重新编译（本次用 Zig 0.17.1）：

    ```sh
    clang -target bpfel-freestanding -O2 -g -mcpu=v2 -c bpf/tls.c -o tls_bpf.o
    ```
- `native/utap-compat/main.go`
  - 仅实现 uTap 所需的 `probe started successfully` 日志和
    `--ecaptureq` WebSocket 握手/保活；不生成、不重放、不伪造明文事件。
- `app/src/main/java/dev/utap/data/Capture.kt`
  - `kernelSupportsEcapture(release)` 解析内核主/次版本，arm64 5.5 以下返回
    false；无法解析时保守返回 true。
- `app/src/main/java/dev/utap/CaptureViewModel.kt`
  - 4.19 上默认选中的引擎为 `libutapcompat.so`，其余内核仍为
    `libecapture.so`。
  - SharedPreferences 用 `compat` / `bundled` 标记，不保存会随更新失效的
    绝对安装路径。
- `app/src/main/java/dev/utap/data/RootCapture.kt`, `ui/Screens.kt`
  - 兼容桥使用独立日志/设置标签，避免继续显示 eCapture 版本状态。
- `app/src/test/java/dev/utap/data/KernelCompatTest.kt`
  - 覆盖 4.19 / 5.4 / 5.5 / 5.10 / 6.6 / 7.x 和无法解析的版本。

## 真机验证（2026-12-28）

设备：Xiaomi Mi 10 (`umi`)，Android 13，Linux
`4.19.157-perf-g1654c70ffa72` aarch64，Magisk 31.1。

1. 使用修复版 `libapkprobes` 启动后成功挂载系统 Conscrypt 的
   `SSL_read/SSL_write/SSL_new/SSL_free/SSL_set_tlsext_host_name`，输出
   `APK_PROBES_READY`。
2. 独立探针抓取目标应用 `com.dfmc.dfpv.sapp`（UID 10271）12 秒：373 个
   TLS 事件全部带非空明文，总 JSON 日志约 610 KB；HTTP/1 请求/响应和
   HTTP/2 二进制均能被解析器识别。
3. uTap 界面在修改后的 helper 下显示 **85 条 / 87.9 KB** 记录，包含
   `HTTP/1 响应 200`、`HTTP/2 stream` 和 `未识别 TLS 明文` 等实际解析结果。
4. 早期对照：未修改的 helper 产生 127 个事件但全部 `data` 为空；根因是
   4.19 arm64 的 `bpf_probe_read` 对用户地址返回 EFAULT，而非事件通道或
   解析器问题。
5. CI run `52253553591` 构建的 Release APK 在保持默认 `binary=bundled`
   配置时自动选择兼容桥；安装后无需手工替换 helper，12 秒抓包显示
   **130 条 / 388.7 KB**（HTTP/1 200、HTTP/2），Magisk 通知关闭后不再弹出
   超级用户提示。

## 已知限制

- 只处理 `SSL_read` / `SSL_write` 的常规调用；`SSL_read_ex` /
  `SSL_write_ex` 的 `size_t *readbytes` 需要额外的用户读，当前跳过，
  不发布虚假事件。
- SNI 依赖 `SSL_set_tlsext_host_name` / `SSL_ctrl` 探针；部分复用连接可能
  没有 SNI，但 HTTP/1 `Host` 或 HTTP/2 `:authority` 仍可恢复域名。
- 明文由用户态在 uretprobe 之后读取，存在目标线程立即覆盖/复用缓冲区的
  竞态；这是 4.19 缺少用户内存 BPF helper 的权衡，不保证与内核内复制
  完全等价。读取失败时按已有事件语义表现为空数据/截断。
- `/proc/<pid>/mem` 需要 root，且目标进程必须仍存活；受目标进程 SELinux
  域与 ROM ptrace 限制影响。
- 本分支只验证采集链路，不包含主动改写/拦截代理；decerter 类
  cgroup socket 重定向与密钥改写需要 Linux 6.6+/Android 15+，不能直接作为
  4.19 的方案。
