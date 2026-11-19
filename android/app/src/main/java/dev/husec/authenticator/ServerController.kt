package dev.husec.authenticator

import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import uniffi.husec_core.AuthnServer

/**
 * 服务端单例：前台服务持有 Rust 端实例，UI 通过轮询读取状态与待审批队列。
 *
 * 之所以使用轮询而不是跨语言回调：审批需要 UI 交互，轮询可以避免
 * 阻塞式跨语言回调把主线程锁死，也便于 Compose 重组。
 */
object ServerController {
    @Volatile
    var server: AuthnServer? = null
        private set

    val running = MutableStateFlow(false)
    val status = MutableStateFlow<JSONObject?>(null)
    val approvals = MutableStateFlow<List<JSONObject>>(emptyList())
    val pendingPairings = MutableStateFlow<List<JSONObject>>(emptyList())
    val peers = MutableStateFlow<List<JSONObject>>(emptyList())
    val audit = MutableStateFlow<List<String>>(emptyList())
    val lastError = MutableStateFlow<String?>(null)

    fun attach(s: AuthnServer) {
        server = s
        running.value = true
        lastError.value = null
    }

    fun detach() {
        runCatching { server?.stop() }
        server = null
        running.value = false
        status.value = null
        approvals.value = emptyList()
        pendingPairings.value = emptyList()
    }

    fun refresh() {
        val s = server ?: return
        try {
            status.value = JSONObject(s.status())
            approvals.value = parseArray(s.pendingApprovals())
            pendingPairings.value = parseArray(s.pendingPairings())
            peers.value = parseArray(s.peers())
            audit.value = parseArray(s.auditTail(50u)).map { it.toString(2) }
        } catch (e: Exception) {
            lastError.value = e.message ?: e.toString()
        }
    }

    fun fingerprint(): String = runCatching { server?.fingerprint() ?: "" }.getOrDefault("")

    fun openPairing(): String? = runCatching { server?.openPairing() }.onFailure {
        lastError.value = it.message
    }.getOrNull()

    fun closePairing() {
        runCatching { server?.closePairing() }
    }

    fun resolveApproval(id: Long, allow: Boolean, uvDone: Boolean): Boolean =
        runCatching { server?.resolveApproval(id.toULong(), allow, uvDone) ?: false }
            .getOrDefault(false)

    fun resolvePairing(accept: Boolean): Boolean =
        runCatching { server?.resolvePairing(accept) ?: false }.getOrDefault(false)

    fun revoke(peerId: String): Boolean =
        runCatching { server?.revokePeer(peerId) ?: false }.getOrDefault(false)

    private fun parseArray(raw: String?): List<JSONObject> {
        if (raw.isNullOrBlank()) return emptyList()
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                arr.optJSONObject(i)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }
}
