package dev.utap.data

import android.app.Application
import android.os.Process as AndroidProcess
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.TimeUnit

data class RewriteRule(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val enabled: Boolean = true,
    val host: String = "",
    val direction: String = "response",
    val find: String = "",
    val replace: String = "",
)

data class RewriteUiState(
    val rules: List<RewriteRule> = emptyList(),
    val busy: Boolean = false,
    val running: Boolean = false,
    val caInstalled: Boolean = false,
    val caFingerprint: String = "",
    val requests: Long = 0,
    val rewrites: Long = 0,
    val interceptHosts: List<String> = emptyList(),
    val lastError: String = "",
    val logTail: String = "",
    val notice: String = "",
    val testBusy: Boolean = false,
    val testResult: String = "",
)

fun RewriteRule.isValidForProxy(): Boolean =
    enabled && host.isNotBlank() && host.trim() != "*" && host.none { it.isWhitespace() } &&
        find.isNotEmpty() && (direction == "request" || direction == "response")

object RewriteRuleCodec {
    fun encodeArray(rules: List<RewriteRule>): String = toJsonArray(rules).toString()

    fun decodeArray(raw: String?): List<RewriteRule> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val obj = array.optJSONObject(i) ?: continue
                    add(
                        RewriteRule(
                            id = obj.optString("id").ifBlank { UUID.randomUUID().toString() },
                            name = obj.optString("name"),
                            enabled = obj.optBoolean("enabled", true),
                            host = obj.optString("host"),
                            direction = obj.optString("direction", "response")
                                .takeIf { it == "request" || it == "response" } ?: "response",
                            find = obj.optString("find"),
                            replace = obj.optString("replace"),
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun toProxyJson(rules: List<RewriteRule>): String =
        JSONObject().put("rules", toJsonArray(rules)).toString(2)

    private fun toJsonArray(rules: List<RewriteRule>): JSONArray = JSONArray().apply {
        rules.forEach { rule ->
            put(
                JSONObject().apply {
                    put("id", rule.id)
                    put("name", rule.name)
                    put("enabled", rule.enabled)
                    put("host", rule.host)
                    put("direction", rule.direction)
                    put("find", rule.find)
                    put("replace", rule.replace)
                }
            )
        }
    }
}

/**
 * Manages the root-side libutapmitm.so process, its local CA and rule file.
 * The proxy only intercepts hosts matched by enabled rules; everything else is
 * relayed as raw TLS. The system CA is bind-mounted into zygote mount namespaces.
 */
class RewriteManager(private val app: Application, private val scope: CoroutineScope) {
    private val prefs = app.getSharedPreferences("utap", 0)
    private val mitmDir = File(app.filesDir, "mitm")
    private val rulesFile = File(mitmDir, "rules.json")
    private val certFile = File(mitmDir, "ca.pem")
    private val markerFile = File(mitmDir, "ca-installed.json")
    private val statusFile = File(mitmDir, "status.json")
    private val logFile = File(mitmDir, "proxy.log")
    private val pidFile = File(mitmDir, "proxy.pid")
    private val binary = File(app.applicationInfo.nativeLibraryDir, "libutapmitm.so").absolutePath

    private val _state = MutableStateFlow(
        RewriteUiState(
            rules = RewriteRuleCodec.decodeArray(prefs.getString("rewriteRules", null)),
            caFingerprint = readFingerprint(),
        )
    )
    val state = _state.asStateFlow()

    @Volatile private var process: Process? = null

    init {
        scope.launch(Dispatchers.IO) {
            while (isActive) {
                refresh()
                delay(1000)
            }
        }
    }

    fun refreshNow() {
        scope.launch(Dispatchers.IO) { refresh() }
    }

    fun dismissNotice() {
        _state.update { it.copy(notice = "") }
    }

    fun dismissTestResult() {
        _state.update { it.copy(testResult = "") }
    }

    fun addOrUpdateRule(rule: RewriteRule) {
        val current = _state.value.rules
        val updated = if (current.any { it.id == rule.id }) {
            current.map { if (it.id == rule.id) rule else it }
        } else {
            current + rule
        }
        saveRules(updated)
    }

    fun deleteRule(id: String) {
        saveRules(_state.value.rules.filterNot { it.id == id })
    }

    fun setRuleEnabled(id: String, enabled: Boolean) {
        saveRules(_state.value.rules.map { if (it.id == id) it.copy(enabled = enabled) else it })
    }

    private fun saveRules(rules: List<RewriteRule>) {
        prefs.edit().putString("rewriteRules", RewriteRuleCodec.encodeArray(rules)).apply()
        _state.update { it.copy(rules = rules) }
        scope.launch(Dispatchers.IO) {
            runCatching {
                ensureDir()
                rulesFile.writeText(RewriteRuleCodec.toProxyJson(rules), Charsets.UTF_8)
            }
        }
    }

    fun installCa() {
        if (_state.value.busy) return
        if (_state.value.running) {
            _state.update { it.copy(notice = "请先停止改包，再重新安装系统 CA") }
            return
        }
        _state.update { it.copy(busy = true, notice = "正在安装系统 CA…") }
        scope.launch(Dispatchers.IO) {
            ensureDir()
            val (code, output) = rootRun("${quote(binary)} --install-ca --cert-dir ${quote(mitmDir.absolutePath)}")
            refresh()
            _state.update {
                it.copy(
                    busy = false,
                    notice = if (code == 0) "系统 CA 已安装。请重启 GuanLan 和目标应用后生效。" else
                        "安装 CA 失败：${output.trim().takeLast(260)}",
                )
            }
        }
    }

    fun removeCa() {
        if (_state.value.busy) return
        _state.update { it.copy(busy = true, notice = "正在移除系统 CA…") }
        scope.launch(Dispatchers.IO) {
            if (_state.value.running) stopProxyInternal()
            val (code, output) = rootRun("${quote(binary)} --remove-ca --cert-dir ${quote(mitmDir.absolutePath)}")
            refresh()
            _state.update {
                it.copy(
                    busy = false,
                    notice = if (code == 0) "系统 CA 已移除。请重启 GuanLan 和目标应用后生效。" else
                        "移除 CA 失败：${output.trim().takeLast(260)}",
                )
            }
        }
    }

    fun start(targetPackage: String, targetLabel: String) {
        if (_state.value.busy || _state.value.running) return
        if (!_state.value.caInstalled) {
            _state.update { it.copy(notice = "请先安装系统 CA（首次安装后需重启 GuanLan）") }
            return
        }
        if (targetPackage.isBlank()) {
            _state.update { it.copy(notice = "请先在抓包页顶部选择目标应用") }
            return
        }
        if (_state.value.rules.none { it.isValidForProxy() }) {
            _state.update { it.copy(notice = "请先添加并启用至少一条有效规则") }
            return
        }
        _state.update { it.copy(busy = true, notice = "正在启动改包代理…") }
        scope.launch(Dispatchers.IO) {
            ensureDir()
            try {
                val appUid = app.packageManager.getApplicationInfo(targetPackage, 0).uid
                val uids = listOf(appUid, AndroidProcess.myUid()).distinct()
                rulesFile.writeText(RewriteRuleCodec.toProxyJson(_state.value.rules), Charsets.UTF_8)
                val command = buildString {
                    // Run outside the app's mount namespace: an earlier CA install
                    // may have left a stale bind-mount over the system trust store.
                    append("exec nsenter -t 1 -m -- ").append(quote(binary))
                    append(" --uid ").append(quote(uids.joinToString(",")))
                    append(" --port 15001")
                    append(" --rules ").append(quote(rulesFile.absolutePath))
                    append(" --cert-dir ").append(quote(mitmDir.absolutePath))
                    append(" --pid-file ").append(quote(pidFile.absolutePath))
                    append(" --status-file ").append(quote(statusFile.absolutePath))
                    append(" --parent ").append(AndroidProcess.myPid())
                    append(" > ").append(quote(logFile.absolutePath)).append(" 2>&1")
                }
                val startedAt = System.currentTimeMillis()
                process = ProcessBuilder("su", "-c", command).redirectErrorStream(true).start()
                var ok = false
                var failure = "代理未在预期时间内就绪"
                for (i in 0 until 60) {
                    delay(100)
                    val status = readStatus()
                    val pid = status?.optInt("pid", 0) ?: 0
                    if (status?.optBoolean("running", false) == true &&
                        status.optLong("startedAt", 0) >= startedAt - 500 && pidAlive(pid)
                    ) {
                        ok = true
                        break
                    }
                    if (process?.isAlive == false) {
                        failure = "代理进程已退出：${logTail(260)}"
                        break
                    }
                }
                if (!ok) stopProxyInternal()
                refresh()
                val label = targetLabel.ifBlank { targetPackage }
                _state.update {
                    it.copy(
                        busy = false,
                        notice = if (ok) "改包代理已启动。请重启目标应用（$label）以建立新连接。"
                        else "启动失败：$failure",
                    )
                }
            } catch (e: Exception) {
                stopProxyInternal()
                refresh()
                _state.update { it.copy(busy = false, notice = "启动失败：${e.message ?: e.javaClass.simpleName}") }
            }
        }
    }

    fun stop() {
        if (_state.value.busy) return
        _state.update { it.copy(busy = true, notice = "正在停止改包代理…") }
        scope.launch(Dispatchers.IO) {
            stopProxyInternal()
            refresh()
            _state.update { it.copy(busy = false, notice = "改包代理已停止，iptables 规则已清理。") }
        }
    }

    private suspend fun stopProxyInternal() {
        var pid = readStatus()?.optInt("pid", 0) ?: 0
        if (pid <= 0) {
            pid = runCatching { pidFile.readText().trim().toInt() }.getOrDefault(0)
        }
        if (pid > 0) {
            rootRun("kill -INT $pid", 5)
            for (i in 0 until 35) {
                if (!pidAlive(pid)) break
                delay(100)
            }
            if (pidAlive(pid)) {
                rootRun("kill -TERM $pid", 5)
                delay(400)
            }
        }
        rootRun("${quote(binary)} --cleanup-only", 10)
        process?.destroy()
        process = null
    }

    fun restartTarget(targetPackage: String) {
        if (targetPackage.isBlank()) {
            _state.update { it.copy(notice = "请先在抓包页顶部选择目标应用") }
            return
        }
        _state.update { it.copy(busy = true, notice = "正在重启目标应用…") }
        scope.launch(Dispatchers.IO) {
            rootRun("am force-stop ${quote(targetPackage)}", 8)
            delay(250)
            val (code, output) = rootRun(
                "monkey -p ${quote(targetPackage)} -c android.intent.category.LAUNCHER 1",
                10,
            )
            _state.update {
                it.copy(
                    busy = false,
                    notice = if (code == 0) "已重启目标应用" else "重启失败：${output.trim().takeLast(220)}",
                )
            }
        }
    }

    fun testRequest(url: String) {
        val target = url.trim()
        if (target.isEmpty()) {
            _state.update { it.copy(notice = "请输入测试 URL") }
            return
        }
        if (!_state.value.running) {
            _state.update { it.copy(notice = "请先启动改包代理") }
            return
        }
        if (_state.value.testBusy) return
        _state.update { it.copy(testBusy = true, testResult = "") }
        scope.launch(Dispatchers.IO) {
            try {
                val client = OkHttpClient.Builder()
                    .dns(object : Dns {
                        override fun lookup(hostname: String): List<InetAddress> {
                            val all = InetAddress.getAllByName(hostname)
                            val v4 = all.filterIsInstance<Inet4Address>()
                            return if (v4.isNotEmpty()) v4 else all.toList()
                        }
                    })
                    .connectTimeout(10, TimeUnit.SECONDS)
                    .readTimeout(20, TimeUnit.SECONDS)
                    .build()
                val request = Request.Builder()
                    .url(target)
                    .header("User-Agent", "GuanLan-Rewrite-Test")
                    .build()
                client.newCall(request).execute().use { response ->
                    val body = response.body?.string().orEmpty()
                    val snippet = body.replace(Regex("\\s+"), " ").trim().take(280)
                    _state.update {
                        it.copy(
                            testBusy = false,
                            testResult = "HTTP ${response.code}\n${snippet.ifBlank { "(空正文)" }}",
                        )
                    }
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        testBusy = false,
                        testResult = "测试失败：${e.message ?: e.javaClass.simpleName}",
                    )
                }
            }
        }
    }

    private fun refresh() {
        runCatching {
            val bootId = bootId()
            val marker = if (markerFile.exists()) runCatching { JSONObject(markerFile.readText()) }.getOrNull() else null
            val markerBoot = marker?.optString("bootId").orEmpty()
            val caInstalled = marker != null &&
                (markerBoot.isBlank() || bootId.isBlank() || markerBoot == bootId)
            val status = readStatus()
            val pid = status?.optInt("pid", 0) ?: 0
            val running = status?.optBoolean("running", false) == true && pidAlive(pid)
            val hosts = status?.optJSONArray("interceptHosts")?.let { array ->
                buildList { for (i in 0 until array.length()) add(array.optString(i)) }
            }.orEmpty()
            val log = logTail(1600)
            val fingerprint = if (certFile.exists()) readFingerprint() else ""
            _state.update {
                it.copy(
                    caInstalled = caInstalled,
                    caFingerprint = fingerprint,
                    running = running,
                    requests = status?.optLong("requests", 0) ?: 0,
                    rewrites = status?.optLong("rewrites", 0) ?: 0,
                    interceptHosts = hosts,
                    lastError = if (running) status?.optString("lastError").orEmpty() else it.lastError,
                    logTail = log,
                )
            }
        }
    }

    private fun readStatus(): JSONObject? = runCatching {
        if (statusFile.exists()) JSONObject(statusFile.readText()) else null
    }.getOrNull()

    private fun ensureDir() {
        if (!mitmDir.exists()) mitmDir.mkdirs()
    }

    /**
     * The proxy runs as root, and Android hides other-UID /proc entries from
     * this app. kill(pid, 0) still distinguishes EPERM (process exists) from
     * ESRCH (process is gone) across UIDs without spawning root for each poll.
     */
    private fun pidAlive(pid: Int): Boolean {
        if (pid <= 0) return false
        return try {
            Os.kill(pid, 0)
            true
        } catch (e: ErrnoException) {
            e.errno == OsConstants.EPERM || e.errno == OsConstants.EACCES
        } catch (_: Exception) {
            false
        }
    }

    private fun bootId(): String = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim()
    }.getOrDefault("")

    private fun readFingerprint(): String = runCatching {
        val digest = MessageDigest.getInstance("SHA-256").digest(certFile.readBytes())
        digest.take(8).joinToString(":") { "%02X".format(it) }
    }.getOrDefault("")

    private fun logTail(limit: Int): String = runCatching {
        if (logFile.exists()) logFile.readText().takeLast(limit) else ""
    }.getOrDefault("")

    private fun rootRun(command: String, timeoutSeconds: Long = 20): Pair<Int, String> {
        return try {
            // The app namespace may contain a stale bind-mount over the system CA
            // directory after remove/reinstall cycles. Root operations must use
            // the init mount namespace so paths and CA copies are always normal.
            val wrapped = "nsenter -t 1 -m -- sh -c " + quote(command)
            val p = ProcessBuilder("su", "-c", wrapped).redirectErrorStream(true).start()
            val output = p.inputStream.bufferedReader().use { it.readText() }
            if (p.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                p.exitValue() to output
            } else {
                p.destroy()
                -1 to (output + "\n(timeout)")
            }
        } catch (e: Exception) {
            -1 to (e.message ?: e.javaClass.simpleName)
        }
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
