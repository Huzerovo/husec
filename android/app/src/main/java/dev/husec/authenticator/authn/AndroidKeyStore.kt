package dev.husec.authenticator.authn

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import uniffi.husec_core.HusecException
import uniffi.husec_core.PlatformKey
import uniffi.husec_core.PlatformKeyStore
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * Android Keystore 实现：私钥保存在 TEE/StrongBox，签名在安全环境内完成。
 *
 * - 密钥按凭据 ID 命名，删除凭据即删除密钥；
 * - 若设备支持强生物识别，密钥要求"每次签名级 UV"（`setUserAuthenticationParameters(0, …)`）；
 * - 优先 StrongBox，不可用时回退 TEE。
 */
class AndroidKeyStore(private val context: Context) : PlatformKeyStore {

    private fun keyStore(): KeyStore =
        KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun aliasFor(credId: ByteArray): String =
        "husec.cred." + credId.joinToString("") { "%02x".format(it) }

    override fun generate(credId: ByteArray): PlatformKey {
        val alias = aliasFor(credId)
        val uv = BiometricGate.uvAvailable(context)
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(uv)
        if (uv) {
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG,
                )
            }
        }
        // StrongBox 优先
        try {
            builder.setIsStrongBoxBacked(true)
            kpg.initialize(builder.build())
        } catch (e: StrongBoxUnavailableException) {
            Log.i(TAG, "StrongBox 不可用，回退 TEE")
            builder.setIsStrongBoxBacked(false)
            kpg.initialize(builder.build())
        } catch (e: Exception) {
            builder.setIsStrongBoxBacked(false)
            kpg.initialize(builder.build())
        }

        val pub = kpg.generateKeyPair().public as ECPublicKey
        return PlatformKey(
            x = to32(pub.w.affineX),
            y = to32(pub.w.affineY),
            alg = -7L,
        )
    }

    override fun sign(credId: ByteArray, message: ByteArray, requireUv: Boolean): ByteArray {
        val alias = aliasFor(credId)
        val key = keyStore().getKey(alias, null) as? PrivateKey
            ?: throw HusecException.Message("凭据密钥不存在（可能已被系统清除）")

        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(key)
        signature.update(message)

        if (BiometricGate.uvAvailable(context)) {
            val ok = BiometricGate.signWithBiometric(
                signature,
                title = "确认签名",
                subtitle = "远程 FIDO 认证请求",
                requireUv = requireUv,
            )
            if (!ok) throw HusecException.Message("用户验证未完成")
        }
        return signature.sign()
    }

    override fun delete(credId: ByteArray) {
        runCatching { keyStore().deleteEntry(aliasFor(credId)) }
    }

    override fun uvAvailable(): Boolean = BiometricGate.uvAvailable(context)

    private fun to32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            raw.size < 32 -> ByteArray(32 - raw.size) + raw
            else -> raw.copyOfRange(raw.size - 32, raw.size)
        }
    }

    companion object {
        private const val TAG = "HusecKeyStore"
        private const val KEYSTORE = "AndroidKeyStore"
    }
}
