package com.oauthlab.demo.shared

/**
 * PKCE helpers (RFC 7636).
 *
 *   code_verifier  = high-entropy random string. The "real secret picture".
 *                    Stays in this app's memory until the token request.
 *   code_challenge = BASE64URL(SHA256(code_verifier)). The "blurry picture".
 *                    Safe to send through the browser: SHA-256 can't be reversed.
 */
object Pkce {
    /** 32 random bytes -> 43 base64url characters (RFC 7636 §4.1 allows 43–128). */
    fun makeVerifier(): String = randomBase64Url(32)

    /** RFC 7636 §4.2, method S256. */
    fun challenge(verifier: String): String = sha256(verifier.toByteArray()).base64Url()
}
