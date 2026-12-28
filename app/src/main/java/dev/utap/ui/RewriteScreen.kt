package dev.utap.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.EnhancedEncryption
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.RestartAlt
import androidx.compose.material.icons.outlined.Send
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.utap.data.RewriteManager
import dev.utap.data.RewriteRule
import dev.utap.data.RewriteUiState
import dev.utap.data.isValidForProxy
import dev.utap.UiState
import java.util.UUID

private fun sampleRule() = RewriteRule(
    name = "示例：改写 example.com 响应",
    host = "example.com",
    direction = "response",
    find = "Example Domain",
    replace = "GuanLan 实时改包成功",
)

@Composable
fun RewriteScreen(
    captureState: UiState,
    rewrite: RewriteManager,
    wide: Boolean,
    onToast: (String) -> Unit,
) {
    val rw by rewrite.state.collectAsStateWithLifecycle()
    var editorOpen by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<RewriteRule?>(null) }
    var testUrl by rememberSaveable { mutableStateOf("https://example.com/") }
    val targetPackage = captureState.config.targetPackage
    val targetLabel = captureState.config.targetLabel.ifBlank { targetPackage.ifBlank { "未选择" } }

    fun openEditor(rule: RewriteRule?) {
        editingRule = rule
        editorOpen = true
    }

    LaunchedEffect(rw.notice) {
        if (rw.notice.isNotBlank()) {
            onToast(rw.notice)
            rewrite.dismissNotice()
        }
    }

    if (editorOpen) {
        RewriteRuleDialog(
            initial = editingRule,
            onDismiss = { editorOpen = false },
            onSave = {
                rewrite.addOrUpdateRule(it)
                editorOpen = false
            },
        )
    }
    if (rw.testResult.isNotBlank()) {
        AlertDialog(
            onDismissRequest = rewrite::dismissTestResult,
            title = { Text("测试请求结果") },
            text = { Text(rw.testResult, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)) },
            confirmButton = { TextButton(onClick = rewrite::dismissTestResult) { Text("知道了") } },
        )
    }

    Box(Modifier.fillMaxSize()) {
        Column(
            Modifier
                .fillMaxWidth()
                .widthIn(max = 920.dp)
                .align(Alignment.TopCenter)
                .verticalScroll(rememberScrollState())
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            PageHeading(
                title = "实时改包",
                description = "系统 CA + 本地透明代理。只拦截规则命中的域名，其余 HTTPS 原样直通。",
                compact = true,
            )
            RewriteStatusCard(
                rw = rw,
                targetPackage = targetPackage,
                targetLabel = targetLabel,
                onInstallCa = rewrite::installCa,
                onRemoveCa = rewrite::removeCa,
                onStart = { rewrite.start(targetPackage, targetLabel) },
                onStop = rewrite::stop,
                onRestartTarget = { rewrite.restartTarget(targetPackage) },
            )
            RewriteTestCard(
                rw = rw,
                url = testUrl,
                onUrlChange = { testUrl = it },
                onTest = { rewrite.testRequest(testUrl) },
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("改写规则 (${rw.rules.count { it.isValidForProxy() }})", style = MaterialTheme.typography.titleMedium)
                    Text("仅匹配的域名会被解密；请求与响应正文支持文本替换", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                OutlinedButton(onClick = { openEditor(null) }, enabled = !rw.busy) {
                    Icon(Icons.Outlined.Add, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("添加规则")
                }
            }
            if (rw.rules.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(22.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                ) {
                    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        EmptyState(
                            icon = Icons.Outlined.Edit,
                            title = "还没有改写规则",
                            description = "添加一条规则后，只有该域名会被透明代理拦截和改写。",
                        )
                        Button(onClick = { openEditor(sampleRule()) }, modifier = Modifier.fillMaxWidth()) {
                            Text("添加示例规则（example.com）")
                        }
                    }
                }
            } else {
                rw.rules.forEach { rule ->
                    RuleCard(
                        rule = rule,
                        onToggle = { rewrite.setRuleEnabled(rule.id, it) },
                        onEdit = { openEditor(rule) },
                        onDelete = { rewrite.deleteRule(rule.id) },
                    )
                }
            }
            RewriteNotesCard()
        }
    }
}

@Composable
private fun RewriteStatusCard(
    rw: RewriteUiState,
    targetPackage: String,
    targetLabel: String,
    onInstallCa: () -> Unit,
    onRemoveCa: () -> Unit,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onRestartTarget: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(shape = RoundedCornerShape(22.dp), color = colors.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (rw.running) "改包代理运行中" else "改包代理未启动", style = MaterialTheme.typography.titleMedium)
                    Text(
                        if (targetPackage.isBlank()) "未选择目标应用" else "目标：$targetLabel（$targetPackage）",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                    )
                }
                Tag(if (rw.running) "运行中" else "已停止", if (rw.running) TagTone.Success else TagTone.Neutral)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Tag(
                    if (rw.caInstalled) "系统 CA 已安装" else "系统 CA 未安装",
                    if (rw.caInstalled) TagTone.Success else TagTone.Warning,
                )
                if (rw.caInstalled && rw.caFingerprint.isNotBlank()) {
                    Text(
                        " SHA-256 ${rw.caFingerprint}",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            if (rw.running) {
                Text("已处理 ${rw.requests} 个请求 · 已改写 ${rw.rewrites} 次", style = MaterialTheme.typography.bodyMedium)
                if (rw.interceptHosts.isNotEmpty()) {
                    Text(
                        "按规则拦截域名：${rw.interceptHosts.joinToString(", ")}",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = if (rw.caInstalled) onRemoveCa else onInstallCa,
                    enabled = !rw.busy && !rw.running,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Outlined.EnhancedEncryption, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(if (rw.caInstalled) "移除系统 CA" else "安装系统 CA")
                }
                OutlinedButton(
                    onClick = onRestartTarget,
                    enabled = !rw.busy && targetPackage.isNotBlank(),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Outlined.RestartAlt, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("重启目标应用")
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onStart,
                    enabled = !rw.busy && !rw.running && rw.caInstalled && targetPackage.isNotBlank() &&
                        rw.rules.any { it.isValidForProxy() },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Outlined.PlayArrow, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("启动改包")
                }
                OutlinedButton(
                    onClick = onStop,
                    enabled = !rw.busy && rw.running,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Outlined.Stop, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("停止改包")
                }
            }
            if (targetPackage.isBlank()) {
                Text("请先在「抓包」页顶部选择目标应用。", style = MaterialTheme.typography.bodySmall, color = colors.error)
            }
            if (!rw.caInstalled) {
                Text("首次使用：安装系统 CA → 重启 GuanLan 和目标应用 → 回到此处启动改包。", style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant)
            } else {
                Text("刚安装/移除证书后，需要重启 GuanLan 与目标应用才会生效。", style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant)
            }
            if (rw.lastError.isNotBlank()) {
                Text("代理错误：${rw.lastError}", style = MaterialTheme.typography.bodySmall, color = colors.error)
            }
            if (rw.logTail.isNotBlank()) {
                var logsOpen by rememberSaveable { mutableStateOf(false) }
                TextButton(onClick = { logsOpen = !logsOpen }) {
                    Text(if (logsOpen) "收起代理日志" else "查看代理日志")
                }
                if (logsOpen) {
                    Text(
                        rw.logTail.takeLast(1200),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = colors.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun RewriteTestCard(
    rw: RewriteUiState,
    url: String,
    onUrlChange: (String) -> Unit,
    onTest: () -> Unit,
) {
    Surface(shape = RoundedCornerShape(22.dp), color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("测试改包", style = MaterialTheme.typography.titleMedium)
            Text(
                "从 GuanLan 自己发一条 HTTPS 请求。规则命中该域名时，返回内容会经过代理改写；需要先重启 GuanLan 让系统 CA 生效。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(
                value = url,
                onValueChange = onUrlChange,
                label = { Text("测试 URL") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = onTest,
                enabled = rw.running && !rw.testBusy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Outlined.Send, null, Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(if (rw.testBusy) "请求中…" else "发送测试请求")
            }
        }
    }
}

@Composable
private fun RuleCard(
    rule: RewriteRule,
    onToggle: (Boolean) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(shape = RoundedCornerShape(18.dp), color = colors.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(rule.name.ifBlank { rule.host }, style = MaterialTheme.typography.titleSmall, maxLines = 1,
                        overflow = TextOverflow.Ellipsis)
                    Text(rule.host, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Switch(checked = rule.enabled, onCheckedChange = onToggle)
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Tag(if (rule.direction == "response") "改响应" else "改请求", TagTone.Info)
                Text(
                    "查找「${rule.find.take(32)}」→ 替换「${rule.replace.take(32)}」",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                IconButton(onClick = onEdit, enabled = !rule.id.isBlank()) {
                    Icon(Icons.Outlined.Edit, "编辑规则", Modifier.size(20.dp))
                }
                IconButton(onClick = onDelete) {
                    Icon(Icons.Outlined.DeleteOutline, "删除规则", Modifier.size(20.dp))
                }
            }
        }
    }
}

@Composable
private fun RewriteNotesCard() {
    Surface(shape = RoundedCornerShape(22.dp), color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("使用边界", style = MaterialTheme.typography.titleMedium)
            Text(
                "• 这是 A 方案：使用本地 CA 解密 HTTP/1.1，会失去「免证书」特性；仅规则命中的域名会被拦截。\n" +
                    "• SSL Pinning 应用在命中域名上会握手失败；把这类域名从规则中移除即可恢复直通。\n" +
                    "• 当前版本客户端仅协商 HTTP/1.1；HTTP/2、QUIC、WebSocket、gRPC 不做正文改写（QUIC 会被阻断以回退 TCP）。\n" +
                    "• 不支持 IPv6 透明重定向；停止改包会清理 iptables，退出 GuanLan 时代理也会自动清理。\n" +
                    "• 系统 CA 仅注入当前开机的 zygote；重启后需要重新安装。不要在公共/非受控设备上长期保留此 CA。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun RewriteRuleDialog(
    initial: RewriteRule?,
    onDismiss: () -> Unit,
    onSave: (RewriteRule) -> Unit,
) {
    var name by remember(initial) { mutableStateOf(initial?.name.orEmpty()) }
    var host by remember(initial) { mutableStateOf(initial?.host.orEmpty()) }
    var direction by remember(initial) { mutableStateOf(initial?.direction ?: "response") }
    var find by remember(initial) { mutableStateOf(initial?.find.orEmpty()) }
    var replace by remember(initial) { mutableStateOf(initial?.replace.orEmpty()) }
    var enabled by remember(initial) { mutableStateOf(initial?.enabled ?: true) }
    val valid = host.isNotBlank() && host.trim() != "*" && host.none { it.isWhitespace() } && find.isNotEmpty()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "新增改写规则" else "编辑改写规则") },
        text = {
            Column(
                Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = name, onValueChange = { name = it }, label = { Text("规则名称（可选）") },
                    singleLine = true, modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = host, onValueChange = { host = it }, label = { Text("域名，如 example.com 或 *.example.com") },
                    singleLine = true, modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = direction == "response",
                        onClick = { direction = "response" },
                        label = { Text("改响应正文") },
                    )
                    FilterChip(
                        selected = direction == "request",
                        onClick = { direction = "request" },
                        label = { Text("改请求正文") },
                    )
                }
                OutlinedTextField(
                    value = find, onValueChange = { find = it }, label = { Text("查找文本") },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = replace, onValueChange = { replace = it }, label = { Text("替换为（可留空表示删除）") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("启用此规则", Modifier.weight(1f))
                    Switch(checked = enabled, onCheckedChange = { enabled = it })
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onSave(
                        RewriteRule(
                            id = initial?.id ?: UUID.randomUUID().toString(),
                            name = name.trim(),
                            enabled = enabled,
                            host = host.trim(),
                            direction = direction,
                            find = find,
                            replace = replace,
                        )
                    )
                },
                enabled = valid,
            ) { Text("保存") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}
