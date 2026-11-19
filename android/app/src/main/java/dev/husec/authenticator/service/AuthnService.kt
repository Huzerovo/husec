package dev.husec.authenticator.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import dev.husec.authenticator.HusecApp
import dev.husec.authenticator.HusecPrefs
import dev.husec.authenticator.MainActivity
import dev.husec.authenticator.R
import dev.husec.authenticator.ServerController
import dev.husec.authenticator.authn.AndroidKeyStore
import uniffi.husec_core.AuthnServer
import uniffi.husec_core.ServerConfig
import java.io.File

/**
 * 前台服务：承载 QUIC 监听与 CTAP 引擎。
 *
 * 注意：Android 系统可能在后台限制长连接；应用被杀死时连接随之断开，
 * 这是平台约束（DESIGN.md 允许"当前会话失效，需重新握手"）。
 */
class AuthnService : Service() {

    private var multicastLock: WifiManager.MulticastLock? = null

    override fun onCreate() {
        super.onCreate()
        startForeground(HusecApp.NOTIFICATION_ID, buildNotification("正在启动…"))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (ServerController.server == null) {
            acquireMulticast()
            try {
                val prefs = HusecPrefs(this)
                val stateDir = File(filesDir, "state").apply { mkdirs() }
                val cfg = ServerConfig(
                    stateDir = stateDir.absolutePath,
                    identityPath = File(stateDir, "identity.pem").absolutePath,
                    listenPort = prefs.port.toUShort(),
                    approvalMode = prefs.approvalMode,
                    rememberTtlS = 86_400uL,
                    idleTimeoutS = 300uL,
                    maxFramePayload = 32_768u,
                    serviceType = "_remotefido._tcp.local.",
                    mdns = prefs.mdns,
                )
                val server = AuthnServer.start(cfg, AndroidKeyStore(this))
                ServerController.attach(server)
                Log.i(TAG, "远程认证器已启动，指纹=${server.fingerprint()}")
                updateNotification(server.fingerprint())
            } catch (e: Exception) {
                Log.e(TAG, "启动失败", e)
                ServerController.lastError.value = e.message ?: e.toString()
                updateNotification("启动失败：${e.message}")
            }
        } else {
            updateNotification(ServerController.fingerprint())
        }
        return START_STICKY
    }

    override fun onDestroy() {
        ServerController.detach()
        multicastLock?.let { if (it.isHeld) it.release() }
        multicastLock = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun acquireMulticast() {
        // mDNS 组播在部分设备上需要显式 MulticastLock
        runCatching {
            val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            multicastLock = wifi.createMulticastLock("husec-mdns").apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, HusecApp.CHANNEL_ID)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(open)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun updateNotification(fingerprint: String) {
        val short = if (fingerprint.length >= 16) fingerprint.substring(0, 16) else fingerprint
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(HusecApp.NOTIFICATION_ID, buildNotification("运行中 · 指纹 $short"))
    }

    companion object {
        private const val TAG = "HusecService"

        fun start(context: Context) {
            val intent = Intent(context, AuthnService::class.java)
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, AuthnService::class.java))
        }
    }
}
