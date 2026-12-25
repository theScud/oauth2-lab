package com.oauthlab.accounts.auth

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/**
 * The app's DPoP key (RFC 9449). It signs a small proof with every token request
 * and every API call, so a stolen access token is useless without this key.
 *
 * The key lives in the Android Keystore (hardware-backed on most phones) and can't
 * be exported. It's created once and loaded on each launch: the refresh token is
 * bound to this key's thumbprint, so a new key would make refresh fail.
 * allowBackup is off, so the key and the encrypted refresh token are removed
 * together on uninstall.
 */
class DPoPKey private constructor(private val alias: String, private val publicKey: ECPublicKey) {

    /** Public key as a JWK: goes in every proof's header. */
    private val x = coordinate(publicKey.w.affineX)
    private val y = coordinate(publicKey.w.affineY)

    /** Signs a proof for ONE request. [accessToken] is set when calling an API: the proof then carries `ath`. */
    fun proof(method: String, url: String, accessToken: String? = null): String {
        val jwk = JSONObject().put("kty", "EC").put("crv", "P-256").put("x", x).put("y", y)
        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("jwk", jwk)
        val claims = JSONObject()
            .put("jti", UUID.randomUUID().toString()) // unique per proof, so a copied proof can't be replayed
            .put("htm", method) // the HTTP method this proof is for
            .put("htu", url) // the URL this proof is for (no query)
            .put("iat", System.currentTimeMillis() / 1000) // proofs are only valid for a short time
        if (accessToken != null) claims.put("ath", sha256(accessToken.toByteArray()))
        val input = "${b64(header.toString().toByteArray())}.${b64(claims.toString().toByteArray())}"
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey())
            update(input.toByteArray())
            sign()
        }
        return "$input.${b64(derToRaw(der))}"
    }

    private fun privateKey() = (KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.getEntry(alias, null) as KeyStore.PrivateKeyEntry).privateKey

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "lab-accounts-dpop"

        /** The key saved in the Keystore, or a new one the first time. */
        fun loadOrCreate(): DPoPKey {
            val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val entry = store.getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry ?: run {
                createKey()
                store.getEntry(ALIAS, null) as KeyStore.PrivateKeyEntry
            }
            return DPoPKey(ALIAS, entry.certificate.publicKey as ECPublicKey)
        }

        private fun createKey() {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).apply {
                initialize(
                    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .build(),
                )
            }.generateKeyPair()
        }

        private fun sha256(bytes: ByteArray) = b64(MessageDigest.getInstance("SHA-256").digest(bytes))

        private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

        /** A P-256 coordinate as exactly 32 bytes (BigInteger may add or drop a leading zero). */
        private fun coordinate(value: BigInteger): String {
            val bytes = value.toByteArray().takeLast(32).toByteArray()
            return b64(ByteArray(32 - bytes.size) + bytes)
        }

        /**
         * Java signs ECDSA in DER (an ASN.1 SEQUENCE of two INTEGERs). JWS ES256 wants
         * the raw 64 bytes r‖s (RFC 7518 §3.4), so unwrap it.
         */
        private fun derToRaw(der: ByteArray): ByteArray {
            var i = 2 + if (der[1].toInt() and 0x80 != 0) der[1].toInt() and 0x7f else 0
            fun integer(): ByteArray {
                require(der[i] == 0x02.toByte()) { "bad DER signature" }
                val length = der[i + 1].toInt()
                val value = der.copyOfRange(i + 2, i + 2 + length).dropWhile { it == 0.toByte() }.toByteArray()
                i += 2 + length
                return ByteArray(32 - value.size) + value
            }
            return integer() + integer()
        }
    }
}
