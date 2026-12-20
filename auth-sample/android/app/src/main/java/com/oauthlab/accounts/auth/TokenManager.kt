package com.oauthlab.accounts.auth

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.oauthlab.accounts.core.LabError
import com.oauthlab.accounts.core.SecureStore
import com.oauthlab.accounts.core.TokenResponse
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The single sign-on session.
 *
 * - ONE refresh token (encrypted, see SecureStore) is the login. It survives restarts.
 * - Access tokens are per resource (service), short-lived, and only in memory.
 * - Need a token for a service? Use the cached one, or get a new one: by token
 *   exchange (RFC 8693) when switching service, or by refresh (RFC 8707).
 * - Refresh tokens rotate (single use), so refreshes must never overlap: the
 *   second would present a token the first just used up. Hence the Mutex.
 */
class TokenManager(private val api: AuthApi, private val store: SecureStore) {
    data class AccessToken(val value: String, val scope: String, val expiresAt: Long) {
        val isFresh get() = expiresAt - System.currentTimeMillis() > 30_000 // renew a little early
    }

    val accessTokens = mutableStateMapOf<String, AccessToken>() // resource -> token
    var refreshToken by mutableStateOf(store.get(KEY))
        private set
    var lastEvent by mutableStateOf("")
        private set

    /** Called when the session ends (sign-out, or the refresh token stopped working). */
    var onSessionEnded: (() -> Unit)? = null

    private val refreshLock = Mutex()

    val hasSession get() = refreshToken != null

    /** After sign-in or sign-up: keep the refresh token, cache the first access token. */
    fun startSession(tokens: TokenResponse, resource: String) {
        save(tokens, resource)
        lastEvent = "Signed in. Refresh token encrypted with an Android Keystore key and saved."
    }

    /** A valid access token for [resource], refreshing if needed. */
    suspend fun token(resource: String): String {
        accessTokens[resource]?.takeIf { it.isFresh }?.let { return it.value }
        refresh(resource)
        return accessTokens[resource]?.value ?: throw LabError.signedOut()
    }

    /** Switching service: exchange a token we hold for one for the new service. No sign-in: that's the SSO. */
    suspend fun switchTo(resource: String): String {
        accessTokens[resource]?.takeIf { it.isFresh }?.let {
            lastEvent = "Reused the cached token for this service."
            return it.value
        }
        val subject = accessTokens.values.firstOrNull { it.isFresh } ?: return token(resource)
        val exchanged = api.exchange(subject.value, resource)
        save(exchanged, resource)
        lastEvent = "Token exchange (RFC 8693): swapped a token for another service into one for this service."
        return exchanged.accessToken
    }

    /** Server said 401: drop the cached token so the next call gets a new one. */
    fun invalidate(resource: String) {
        accessTokens.remove(resource)
    }

    /** Debug: pretend every access token expired, to watch the refresh happen. */
    fun expireAccessTokens() {
        accessTokens.clear()
        lastEvent = "Dropped all access tokens. The next call will refresh."
    }

    suspend fun refresh(resource: String, force: Boolean = false) = refreshLock.withLock {
        // Someone else may have refreshed while we waited for the lock.
        if (!force && accessTokens[resource]?.isFresh == true) return@withLock
        val current = refreshToken ?: throw LabError.signedOut()
        try {
            save(api.refresh(current, resource), resource)
            lastEvent = "Refreshed (RFC 6749 §6 + RFC 8707 resource). The old refresh token is now dead: rotation."
        } catch (e: LabError) {
            if (e.code == "invalid_grant") {
                // Revoked, expired, or the server restarted: the login is over.
                endSession()
                throw LabError.signedOut()
            }
            throw e
        }
    }

    suspend fun signOut() {
        refreshToken?.let { runCatching { api.revoke(it) } } // kills every service token of this login
        endSession()
    }

    private fun save(tokens: TokenResponse, resource: String) {
        accessTokens[resource] = AccessToken(tokens.accessToken, tokens.scope, System.currentTimeMillis() + tokens.expiresIn * 1000L)
        tokens.refreshToken?.let {
            refreshToken = it
            store.put(KEY, it)
        }
    }

    private fun endSession() {
        store.remove(KEY)
        refreshToken = null
        accessTokens.clear()
        onSessionEnded?.invoke()
    }

    private companion object {
        const val KEY = "refresh_token"
    }
}
