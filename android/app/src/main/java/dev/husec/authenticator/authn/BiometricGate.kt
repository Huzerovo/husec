package dev.husec.authenticator.authn

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.lang.ref.WeakReference
import java.security.Signature
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 生物识别网关。
 *
 * Rust 侧的签名调用会阻塞在后台线程，这里把 `BiometricPrompt` 投递到主线程，
 * 并用 `CryptoObject` 绑定签名操作，实现真正的"每次签名级 UV"。
 */
object BiometricGate {
    private const val TAG = "HusecBiometric"
    private val executor = Executors.newSingleThreadExecutor()

    @Volatile
    private var activityRef: WeakReference<FragmentActivity>? = null

    fun attach(activity: FragmentActivity) {
        activityRef = WeakReference(activity)
    }

    fun detach(activity: FragmentActivity) {
        if (activityRef?.get() === activity) activityRef = null
    }

    fun uvAvailable(context: Context): Boolean {
        val manager = context.getSystemService(BiometricManager::class.java) ?: return false
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun signWithBiometric(
        signature: Signature,
        title: String,
        subtitle: String,
        requireUv: Boolean,
    ): Boolean {
        val activity = activityRef?.get()
        if (activity == null) {
            Log.w(TAG, "无前台 Activity，无法完成 UV")
            return false
        }
        val latch = CountDownLatch(1)
        val ok = AtomicBoolean(false)

        activity.runOnUiThread {
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        ok.set(true)
                        latch.countDown()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        Log.w(TAG, "生物识别错误 $errorCode: $errString")
                        latch.countDown()
                    }

                    override fun onAuthenticationFailed() {
                        // 保持提示，等待用户重试
                    }
                },
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(false)
                .build()
            prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
        }

        val completed = latch.await(60, TimeUnit.SECONDS)
        val success = completed && ok.get()
        if (!success) Log.w(TAG, "UV 未通过（requireUv=$requireUv）")
        return success
    }

    /** 仅用于 makeCredential 等"无签名"场景的 UV/UP 确认。 */
    fun authenticateSimple(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
    ): Boolean {
        val latch = CountDownLatch(1)
        val ok = AtomicBoolean(false)
        activity.runOnUiThread {
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        ok.set(true)
                        latch.countDown()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        latch.countDown()
                    }
                },
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(info)
        }
        return latch.await(60, TimeUnit.SECONDS) && ok.get()
    }

    /** 供密钥参数使用：强生物识别对应的 Keystore 认证类型。 */
    fun keystoreAuthType(): Int = KeyProperties.AUTH_BIOMETRIC_STRONG
}
