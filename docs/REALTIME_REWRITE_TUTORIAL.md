# GuanLan Rewrite 实时改包（A 方案）图文教程

本教程对应本仓库新增的底部导航 **「改包」** 页面，在当前测试机
Xiaomi Mi 10（`umi`，Android 13 / API 33，Linux 4.19.157 arm64，Magisk 31.1）
上完成过端到端验证。

> 验证构建：GuanLan 0.8.0 / commit `f3482ae`（GuanLan 0.8.0，CI run
> [`52274095011`](https://github.com/ShineTJKU/GuanLan/actions/runs/52274095011)）。
> 下文截图全部来自这台 Mi 10 上安装该 CI Release APK 后的实际操作。

## 1. 先理解它做什么、不做什么

这是之前评估中的 **A 方案**：

1. 在 GuanLan 里安装一个本地生成的 CA 到 Android 系统证书目录（通过进入
   zygote 的挂载命名空间 bind-mount，只对安装后新启动的应用生效）；
2. 用 root `iptables` 按 UID 把目标应用和 GuanLan 自己的 TCP 443 重定向到本地
   代理 `127.0.0.1:15001`，并阻断这些 UID 的 UDP 443（QUIC）以促使回退 TCP；
3. 代理按 ClientHello 的 SNI 分流：**只有启用了规则且域名命中的连接**才做
   TLS 终结；其他域名原样 TCP 透传；
4. 命中规则后只协商 HTTP/1.1，对请求/响应正文执行文本查找替换，再转发到
   真实服务器。

能力边界：

- **不再免证书**：必须安装并信任本地 CA。
- 仅 **HTTP/1.1** 明文正文可改写；HTTP/2、QUIC、WebSocket、gRPC 不做改写
  （QUIC 会被阻断以回退 TCP）。
- **SSL Pinning** 应用在命中域名上会握手失败；把该域名从规则中移除即可恢复
  原样透传。
- 不支持 IPv6 透明重定向（设备无 `ip6tables nat` 表）；IPv6 连接会绕过改包。
- 单方向正文上限 8 MB；查找内容为空或域名格式非法时规则不会生效。
- 系统 CA 只注入当前开机的 zygote 挂载命名空间；**重启手机后需要重新安装
  CA**，UI 会依据 `bootId` 显示为未安装。
- 主机名按 SNI 精确匹配，或使用 `*.example.com` 形式通配子域名。

## 2. 准备

- 一台已 root 的 arm64 Android 设备（本机为 Magisk 31.1，需要 `su` 和
  `/system/bin/nsenter`）。
- 安装本仓库 CI/Release 出的 APK。注意：当前 GitHub Actions 在没有固定
  keystore 时会使用本次构建的 debug 签名，不同 run 的包不能直接覆盖安装；
  更新时需先卸载旧包（会清数据）或自行配置 `UTAP_KEYSTORE_*` secrets。
- 先在「抓包」页顶部选择目标应用。公开版截图与文档已将目标应用名、包名和 UID
  打码/脱敏；改包页会显示你当前选择的目标。
- 只对你自己的测试应用、测试环境使用；不要在车控等真实业务请求上做破坏性
  改写。

## 3. 打开「改包」页

启动 GuanLan，点底部导航最右侧的 **改包**（铅笔图标）。页面顶部会显示当前目标、
代理状态、系统 CA 状态，下面是测试改包、规则列表和使用边界。

## 4. 安装系统 CA，并重启应用

1. 在「改包代理未启动」卡片中点 **安装系统 CA**，等待 1–2 秒。
2. 成功后按钮变为 **移除系统 CA**，状态显示 **系统 CA 已安装** 和本地 CA 的
   SHA-256 指纹：

![安装系统 CA 后](images/realtime-rewrite/01-ca-installed.png)

3. **重启 GuanLan**（从最近任务划掉或系统设置强制停止后重新打开）。因为 GuanLan
   当前进程在挂载 CA 之前就已启动，不重启的话它自己发出的测试请求不信任新
   CA。安装/移除 CA 后页面也会提示这一步。
4. 回到改包页，点 **重启目标应用**。本机验证时它成功把目标应用冷启动到前台
   （进程已重启）。

> 只切换页面不够；新启动的应用进程才会继承新的 zygote 挂载。

## 5. 添加一条改写规则

规则列表为空时会显示「还没有改写规则」和 **添加示例规则（example.com）**
按钮；也可以点右上角 **添加规则** 手填。

1. 在空的规则卡片点 **添加示例规则（example.com）**。
2. 弹出的「编辑改写规则」对话框会自动填入：
   - 规则名称：`示例：改写 example.com 响应`
   - 域名：`example.com`
   - 方向：**改响应正文**
   - 查找文本：`Example Domain`
   - 替换为：`GuanLan 实时改包成功`
   - 启用此规则：开

   ![编辑示例规则](images/realtime-rewrite/02-rule-dialog.png)

3. 点 **保存**。规则卡片出现后，列表显示「改写规则 (1)」，可随时用开关启停、
   用铅笔编辑、用垃圾桶删除：

   ![保存后的规则卡片](images/realtime-rewrite/03-rule-saved.png)

字段说明：

- **域名**：按 TLS SNI 匹配。`example.com` 精确匹配；`*.example.com` 匹配其
  子域名。不要在域名里写 `https://`、端口或路径。
- **方向**：`改响应正文` 改服务器返回的正文；`改请求正文` 改发往服务器的
  正文。
- **查找文本 / 替换为**：普通文本查找替换，区分大小写；替换留空表示删除。
  请求正文与响应正文分别应用启用且方向匹配的规则。

## 6. 启动改包代理

向上滚回页面顶部，点 **启动改包**。状态应变为：

- **改包代理运行中** / 绿色 **运行中**
- 出现按规则拦截域名：`example.com`
- 「启动改包」禁用、「停止改包」可用

测试成功后这个卡片还会显示已处理请求数和改写次数（见下一节截图）。

## 7. 发送测试请求验证

1. 向下滚动到「测试改包」，测试 URL 默认是 `https://example.com/`，不要改。
2. 点 **发送测试请求**。GuanLan 会从自己的 UID 发一条 HTTPS GET（DNS 强制
   IPv4），该请求经过透明重定向进入本地代理。
3. 几秒内弹出「测试请求结果」对话框：
   - 状态码 **HTTP 200**
   - 正文开头是示例页 HTML，其中 `<title>` 已变成
     `GuanLan 实时改包成功`

   ![测试请求结果：HTTP 200 且标题被改写](images/realtime-rewrite/05-test-result.png)

4. 点 **知道了**。向上滚回顶部，状态卡应显示：
   **已处理 1 个请求 · 已改写 1 次**，拦截域名 `example.com`，
   系统 CA 指纹不变：

   ![运行中且计数为 1/1](images/realtime-rewrite/04-running-after-test.png)

在验证机上同时检查了 root 侧状态文件：

```json
{
  "running": true,
  "pid": 23593,
  "port": 15001,
  "uids": ["<目标应用 UID，已脱敏>", "<GuanLan UID，已脱敏>"],
  "requests": 1,
  "rewrites": 1,
  "interceptHosts": ["example.com"],
  "lastError": ""
}
```

其中 `uids` 同时包含目标应用与 GuanLan 自身的 UID（公开版已脱敏）；本次改写
通过 GuanLan 测试请求验证，目标应用的 UID 重定向跳转已同时安装。为避免影响
真实车控业务，没有对目标应用的线上业务请求做正文改写。

## 8. 在目标应用上使用

1. 确认 CA 已安装、GuanLan 和目标应用都已重启、代理正在运行。
2. 添加一条针对你要调试的测试域名的规则（建议先用自建测试域名或测试环境
   域名，而不是真实生产服务）。
3. 操作目标应用触发该域名请求，回到改包页查看请求/改写计数与拦截域名；
   也可以点「查看代理日志」排查代理是否收到连接。
4. 如果目标应用是 SSL Pinning 且在命中域名上出现网络错误/证书错误，把该
   域名从规则中移除/禁用后重启代理，即可恢复该域名的原样透传。

## 9. 停止与清理

1. 点 **停止改包**。代理收到信号后会停止监听、恢复/清理 `iptables` 的
   `UTAP_MITM` nat 链和 QUIC 过滤链，并更新状态为未启动：

   ![停止后状态](images/realtime-rewrite/06-stopped.png)

2. 验证机确认停止后 `iptables -t nat -S OUTPUT` 只剩系统自带的
   `wmsctrl_nat_OUTPUT`，没有 `UTAP_MITM` 跳转，也没有 `libutapmitm.so` 进程。
3. 如不再使用，建议再点 **移除系统 CA**，然后重启 GuanLan 和目标应用。移除后
   新启动的应用不再信任该本地 CA；旧进程要重启才会丢掉它。
4. 重启手机也会清掉 zygote 中的 bind-mount；下次使用时按第 4 步重新安装 CA。

## 10. 常见问题

| 现象 | 处理 |
| --- | --- |
| 「启动改包」是灰色/点击提示先安装 CA | 先点「安装系统 CA」，再重启 GuanLan；同时确认至少有一条已启用且有效的规则、已选择目标应用 |
| 安装 CA 后自己的测试请求报证书不受信任 | 没有重启 GuanLan；从最近任务划掉或强制停止后重开，再启动代理测试 |
| 报错含 `readdirent /system/etc/security/cacerts` | 旧构建的 app 挂载命名空间残留问题；使用本教程对应的最新构建（root 操作已通过 `nsenter -t 1 -m` 在 init 挂载命名空间执行） |
| 弹出「是否允许 GuanLan 发送通知」 | 点「始终允许」即可；root 弹窗本身已通过 Magisk `notification=0` 关闭 |
| 目标应用命中域名后报网络错误 | 可能是 SSL Pinning；移除/禁用该域名规则，或先在测试环境验证；不要对真实车控请求做破坏性测试 |
| 页面显示规则命中但没有改写 | 确认域名与 SNI 一致、方向正确、规则启用、查找文本大小写完全一致；查看代理日志 |
| 修改规则后不生效 | 代理热读取规则文件；若仍不生效，停止后重新启动代理，并确认规则是有效启用状态 |
| 重启手机后不能改写 | 正常，系统 CA 挂载和代理状态不会跨重启保留；重新安装 CA、重启 GuanLan/目标应用，再启动代理 |

## 11. 验证记录与实现位置

- 代理源码：`native/utap-mitm/`（Go，编译为 `libutapmitm.so`）。
- UI/管理器：`app/src/main/java/dev/utap/ui/RewriteScreen.kt`、
  `app/src/main/java/dev/utap/data/Rewrite.kt`。
- 真机验证摘要与已知限制：`docs/VALIDATION.md`。
- 路线评估：`docs/ACTIVE_REWRITE_PLAN.md`。
- 电脑大屏协同验证：`docs/VALIDATION.md` 的「电脑大屏协同」小节。
