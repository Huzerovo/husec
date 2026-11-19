package dev.husec.authenticator

import android.content.Context
import android.content.SharedPreferences

/** 本地设置（不影响密钥与凭据，只影响服务参数）。 */
class HusecPrefs(context: Context) {
    private val sp: SharedPreferences =
        context.getSharedPreferences("husec", Context.MODE_PRIVATE)

    var port: Int
        get() = sp.getInt("port", 8443)
        set(v) = sp.edit().putInt("port", v).apply()

    var mdns: Boolean
        get() = sp.getBoolean("mdns", true)
        set(v) = sp.edit().putBoolean("mdns", v).apply()

    var approvalMode: String
        get() = sp.getString("mode", "per_request") ?: "per_request"
        set(v) = sp.edit().putString("mode", v).apply()
}
