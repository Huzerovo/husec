package dev.husec.authenticator.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.husec.authenticator.HusecPrefs
import dev.husec.authenticator.ServerController
import dev.husec.authenticator.authn.BiometricGate
import dev.husec.authenticator.service.AuthnService
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject

@Composable
private fun <T> StateFlow<T>.collectAsStateCompat(): State<T> = collectAsState()

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppRoot(activity: FragmentActivity) {
    var tab by remember { mutableIntStateOf(0) }
    val context = LocalContext.current
    val running by ServerController.running.collectAsStateCompat()
    val approvals by ServerController.approvals.collectAsStateCompat()
    val status by ServerController.status.collectAsStateCompat()

    LaunchedEffect(Unit) {
        while (true) {
            ServerController.refresh()
            delay(500)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("远程认证器") },
                actions = {
                    val fp = status?.optString("fingerprint").orEmpty()
                    if (fp.isNotEmpty()) {
                        Text(
                            fp.take(12),
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(end = 12.dp),
                        )
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Filled.Home, null) },
                    label = { Text("主页") },
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Filled.Shield, null) },
                    label = { Text("设备") },
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Filled.List, null) },
                    label = { Text("审计") },
                )
                NavigationBarItem(
                    selected = tab == 3,
                    onClick = { tab = 3 },
                    icon = { Icon(Icons.Filled.Settings, null) },
                    label = { Text("设置") },
                )
            }
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
        ) {
            when (tab) {
                0 -> HomeScreen(activity, running, status, approvals)
                1 -> PeersScreen()
                2 -> AuditScreen()
                else -> SettingsScreen(running)
            }
        }
    }

    if (running) {
        ApprovalDialogs(activity, approvals)
        PairingDialog()
    }
}

@Composable
private fun HomeScreen(
    activity: FragmentActivity,
    running: Boolean,
    status: JSONObject?,
    approvals: List<JSONObject>,
) {
    val context = LocalContext.current
    var pairingCode by remember { mutableStateOf<String?>(null) }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(4.dp))
        StatusCard(running, status, approvals.size)

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = {
                    if (running) AuthnService.stop(context) else AuthnService.start(context)
                },
                modifier = Modifier.weight(1f),
            ) { Text(if (running) "停止服务" else "启动服务") }
            OutlinedButton(
                onClick = { ServerController.refresh() },
                modifier = Modifier.weight(1f),
            ) { Text("刷新") }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("配对", style = MaterialTheme.typography.titleMedium)
                Text(
                    "在 Linux 设备 A 上执行：husecctl pair --endpoint quic://<本机IP>:${HusecPrefs(context).port}，并输入下方 6 位码。",
                    style = MaterialTheme.typography.bodySmall,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        pairingCode = ServerController.openPairing()
                    }, enabled = running) { Text("生成配对码") }
                    OutlinedButton(onClick = {
                        ServerController.closePairing()
                        pairingCode = null
                    }, enabled = running) { Text("关闭窗口") }
                }
                pairingCode?.let {
                    Text(
                        it,
                        style = MaterialTheme.typography.displayMedium,
                        fontFamily = FontFamily.Monospace,
                    )
                    Text("配对码 30 秒内有效，过期后重新生成。", style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("安全说明", style = MaterialTheme.typography.titleMedium)
                Text(
                    "· 私钥保存在 Android Keystore（优先 StrongBox），签名在安全环境内完成。\n" +
                        "· 每个远程请求都会在本机请求确认；需要 UV 时由系统生物识别完成。\n" +
                        "· 设备 A 传来的\"已批准\"标记不会被信任。\n" +
                        "· 审计仅记录 RP、操作、结果，不含签名原文。",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        val err by ServerController.lastError.collectAsStateCompat()
        err?.let {
            Text("错误：$it", color = MaterialTheme.colorScheme.error)
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun StatusCard(running: Boolean, status: JSONObject?, pending: Int) {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (running) MaterialTheme.colorScheme.surfaceVariant
            else MaterialTheme.colorScheme.surface,
        ),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                if (running) "运行中" else "已停止",
                style = MaterialTheme.typography.titleLarge,
                color = if (running) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            )
            if (status != null) {
                InfoRow("已配对设备", status.optInt("pairings").toString())
                InfoRow("已存储凭据", status.optInt("credentials").toString())
                InfoRow("软件 PIN", if (status.optBoolean("pin_set")) "已设置" else "未设置")
                InfoRow("生物识别", if (status.optBoolean("uv_available")) "可用" else "不可用")
                InfoRow("待审批", pending.toString())
                InfoRow("本机指纹", status.optString("fingerprint").take(24) + "…")
            } else if (running) {
                Text("正在读取状态…", style = MaterialTheme.typography.bodySmall)
            } else {
                Text("点击下方按钮启动远程认证器；需保持本应用在前台服务中运行。",
                    style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodyMedium)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun PeersScreen() {
    val peers by ServerController.peers.collectAsStateCompat()
    var revokeTarget by remember { mutableStateOf<String?>(null) }

    if (peers.isEmpty()) {
        Column(Modifier.padding(top = 24.dp)) {
            Text("尚无已配对设备。")
            Spacer(Modifier.height(8.dp))
            Text(
                "在设备 A 上打开配对窗口后，使用 husecctl pair 完成配对。",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        return
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(peers) { p ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(p.optString("peer_id"), style = MaterialTheme.typography.titleSmall)
                    Text(
                        "指纹 " + p.optString("fp").take(32) + "…",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                    TextButton(onClick = { revokeTarget = p.optString("peer_id") }) {
                        Text("撤销配对", color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }

    revokeTarget?.let { peer ->
        AlertDialog(
            onDismissRequest = { revokeTarget = null },
            title = { Text("撤销配对") },
            text = { Text("撤销后该设备的所有会话立即失效，且必须重新配对。") },
            confirmButton = {
                TextButton(onClick = {
                    ServerController.revoke(peer)
                    revokeTarget = null
                }) { Text("确认撤销") }
            },
            dismissButton = {
                TextButton(onClick = { revokeTarget = null }) { Text("取消") }
            },
        )
    }
}

@Composable
private fun AuditScreen() {
    val lines by ServerController.audit.collectAsStateCompat()
    if (lines.isEmpty()) {
        Text("暂无审计记录。", Modifier.padding(top = 24.dp))
        return
    }
    LazyColumn(contentPadding = PaddingValues(vertical = 8.dp)) {
        items(lines) { line ->
            Text(
                line,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.padding(vertical = 2.dp),
            )
            HorizontalDivider()
        }
    }
}

@Composable
private fun SettingsScreen(running: Boolean) {
    val context = LocalContext.current
    val prefs = remember { HusecPrefs(context) }
    var portText by remember { mutableStateOf(prefs.port.toString()) }
    var mdns by remember { mutableStateOf(prefs.mdns) }
    var mode by remember { mutableStateOf(prefs.approvalMode) }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(8.dp))
        Text("监听端口", style = MaterialTheme.typography.titleSmall)
        OutlinedTextField(
            value = portText,
            onValueChange = { portText = it.filter { c -> c.isDigit() }.take(5) },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Text("审批粒度", style = MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(
                "per_request" to "每次",
                "per_session" to "本次会话",
                "remember" to "记住",
            ).forEach { (value, label) ->
                FilterChip(
                    selected = mode == value,
                    onClick = { mode = value },
                    label = { Text(label) },
                )
            }
        }
        Text(
            "「记住」仅对 getAssertion 生效，默认 24 小时；makeCredential 始终需要本机确认。",
            style = MaterialTheme.typography.bodySmall,
        )

        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("mDNS 广播")
            Switch(checked = mdns, onCheckedChange = { mdns = it })
        }
        Text(
            "TXT 仅包含协议版本、实例 ID、能力位，不含设备名或用户身份。",
            style = MaterialTheme.typography.bodySmall,
        )

        Button(
            onClick = {
                prefs.port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: 8443
                prefs.mdns = mdns
                prefs.approvalMode = mode
                AuthnService.stop(context)
                AuthnService.start(context)
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (running) "保存并重启服务" else "保存") }

        Spacer(Modifier.height(16.dp))
        Text("关于", style = MaterialTheme.typography.titleSmall)
        Text(
            "RemoteFIDO 设备 B。核心协议由 Rust 实现，密钥与签名位于 Android Keystore。\n" +
                "本应用不声称通过 FIDO 联盟认证。",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun ApprovalDialogs(activity: FragmentActivity, approvals: List<JSONObject>) {
    val item = approvals.firstOrNull() ?: return
    val id = item.optLong("id")
    val rp = item.optString("rp_id")
    val op = item.optString("operation")
    val uvRequired = item.optBoolean("uv_required")
    val peer = item.optString("peer_label")
    var busy by remember(id) { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = { /* 必须显式选择 */ },
        title = { Text(if (op == "makeCredential") "创建通行密钥" else "使用通行密钥登录") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("网站（RP ID）：$rp")
                Text("来源设备：$peer")
                Text("操作：$op")
                if (uvRequired) {
                    Text("此请求需要本机生物识别验证。")
                }
                if (busy) {
                    Text("等待系统验证…", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    if (uvRequired && op != "getAssertion") {
                        busy = true
                        val ok = BiometricGate.authenticateSimple(
                            activity,
                            "确认身份",
                            "RP：$rp",
                        )
                        ServerController.resolveApproval(id, ok, ok)
                        busy = false
                    } else {
                        // getAssertion 的 UV 由 Keystore 在签名时强制完成
                        ServerController.resolveApproval(id, true, uvRequired)
                    }
                },
            ) { Text("允许") }
        },
        dismissButton = {
            TextButton(onClick = {
                ServerController.resolveApproval(id, false, false)
            }) { Text("拒绝") }
        },
    )
}

@Composable
private fun PairingDialog() {
    val pending by ServerController.pendingPairings.collectAsStateCompat()
    val item = pending.firstOrNull() ?: return
    AlertDialog(
        onDismissRequest = { },
        title = { Text("配对请求") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("有设备请求与本机配对")
                Text("对端指纹：" + item.optString("fp").take(32) + "…", fontFamily = FontFamily.Monospace)
                Text("配对码：" + item.optString("code"))
                Text(
                    "请确认该指纹与设备 A 上 husecctl status 显示的本机指纹一致。",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { ServerController.resolvePairing(true) }) { Text("确认配对") }
        },
        dismissButton = {
            TextButton(onClick = { ServerController.resolvePairing(false) }) { Text("拒绝") }
        },
    )
}
