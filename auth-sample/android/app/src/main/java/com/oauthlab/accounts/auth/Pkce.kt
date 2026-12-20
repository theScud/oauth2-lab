package com.oauthlab.accounts.auth

import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * PKCE (RFC 7636). Native login has no redirect to intercept, but the code still
 * comes back in a response that a proxy or a log could see: the verifier, kept
 * in memory here, is what makes that code useless to anyone else.
 */
class Pkce {
    val verifier: String = b64(ByteArray(32).also { SecureRandom().nextBytes(it) })
    val challenge: String = b64(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))

    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
}
