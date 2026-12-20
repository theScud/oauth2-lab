package com.oauthlab.demo.dpop

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.oauthlab.demo.shared.base64Url
import com.oauthlab.demo.shared.sha256
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID

class DPoPProof(val jwt: String, val explained: String)

/**
 * The app's DPoP key (RFC 9449): an ES256 / P-256 key pair in the Android Keystore.
 * The private key is created inside the Keystore (hardware-backed on most phones)
 * and can't be exported: the app can ask it to sign, never read it.
 */
class DPoPKey private constructor(private val privateKey: PrivateKey, private val publicKey: ECPublicKey) {

    companion object {
        /** Makes a fresh key pair under [alias], replacing any previous one. */
        fun generate(alias: String = "oauthlab-dpop"): DPoPKey {
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            generator.initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build(),
            )
            val pair = generator.generateKeyPair()
            return DPoPKey(pair.private, pair.public as ECPublicKey)
        }

        /** A P-256 coordinate as exactly 32 bytes (BigInteger may add or drop leading zeros). */
        private fun coordinate(value: BigInteger): String {
            val bytes = value.toByteArray().takeLast(32).toByteArray()
            return (ByteArray(32 - bytes.size) + bytes).base64Url()
        }
    }

    private val x = coordinate(publicKey.w.affineX)
    private val y = coordinate(publicKey.w.affineY)

    /** Public key as a JWK: goes in every proof's header. */
    private val jwk get() = JSONObject().put("kty", "EC").put("crv", "P-256").put("x", x).put("y", y)

    /**
     * JWK thumbprint (RFC 7638): SHA-256 of the required members, sorted, no spaces.
     * The AS stores this as the token's "jkt": the token now belongs to this key.
     */
    val thumbprint: String = sha256("""{"crv":"P-256","kty":"EC","x":"$x","y":"$y"}""".toByteArray()).base64Url()

    fun proof(method: String, url: String, accessToken: String? = null): DPoPProof {
        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("jwk", jwk)
        val claims = JSONObject()
            .put("jti", UUID.randomUUID().toString()) // unique id: the server rejects a proof it has seen
            .put("htm", method) // only valid for this HTTP method…
            .put("htu", url) // …and this URL
            .put("iat", System.currentTimeMillis() / 1000) // …and for about a minute
        if (accessToken != null) claims.put("ath", sha256(accessToken.toByteArray()).base64Url()) // …and this token
        val input = "${header.toString().base64Url()}.${claims.toString().base64Url()}"
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(input.toByteArray())
            sign()
        }
        return DPoPProof(
            jwt = "$input.${derToRaw(der).base64Url()}",
            explained = "header = ${header.toString(2)}\nclaims = ${claims.toString(2)}".replace("\\/", "/"),
        )
    }

    /**
     * Java signs ECDSA in DER (an ASN.1 SEQUENCE of two INTEGERs). JWS ES256 wants the
     * raw 64 bytes r||s (RFC 7518 §3.4), so unwrap it.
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
