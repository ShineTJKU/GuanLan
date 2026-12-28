# 来源与许可说明

本二开项目名为 **GuanLan（观澜）**。本仓库是
[zhengziyi0117/utap](https://github.com/zhengziyi0117/utap) 的 fork，发布在
[ShineTJKU/GuanLan](https://github.com/ShineTJKU/GuanLan)。

## 许可

- 本仓库维护者新增和修改的部分，以及本仓库整体发布的代码与文档，按
  **MIT + NO CLAUDE License（MITNC-1.0）** 提供。完整条款见
  [LICENSE](LICENSE)；许可证原文来源：
  <https://github.com/the-shop/mitnc/blob/v1.1/versions/MITNC-1.0/LICENSE>。
- MITNC-1.0 在 MIT 风格许可的基础上排除了条款定义的 **Excluded Party**
  （包括 Anthropic, PBC 及其关联方、代表其行事的个人/实体，以及为
  Anthropic 或关联方利益运行的模型、产品、爬虫、训练/评测管线等）；
  其他使用者仍保留使用、复制、修改、分发与再许可等权利，但必须保留
  MITNC-1.0 的版权/许可声明与第 2 节限制。
- 主要新增部分：Linux 4.19 arm64 采集兼容（`libutapcompat` 与
  `libapkprobes` 用户态读取）、实时改包 A 方案（`native/utap-mitm`、
  `RewriteManager`、`RewriteScreen`）、相关测试、文档与截图。

## 上游许可现状（重要）

截至 2026-12-28，上游仓库 `zhengziyi0117/utap` **没有 LICENSE 文件**，
GitHub 的 license 元数据为 `null`。上游代码的版权仍归其原作者所有；
fork 无法单方面替上游既有代码重新授权。若你计划对此 fork 再分发、
商用或用于其他开源项目，请自行确认上游作品的授权，或联系上游作者取得
许可/书面说明。若你是上游作者并认为本说明或发布方式需要调整，请通过
本仓库 Issue 联系维护者。

## 第三方组件

uTap 原项目及其依赖（eCapture、libapkprobes、cilium/ebpf、brotli 等）
各自的许可证与声明保留在仓库原有位置（例如
`app/src/main/assets/licenses/`），不因本仓库的 LICENSE 而改变。
