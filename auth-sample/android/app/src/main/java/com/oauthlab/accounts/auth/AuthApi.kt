package com.oauthlab.accounts.auth

import android.net.Uri
import com.oauthlab.accounts.LabConfig
import com.oauthlab.accounts.core.ChallengeResult
import com.oauthlab.accounts.core.ChallengeStep
import com.oauthlab.accounts.core.HttpClient
import com.oauthlab.accounts.core.LabError
import com.oauthlab.accounts.core.LabService
import com.oauthlab.accounts.core.OutboxMessage
import com.oauthlab.accounts.core.TokenResponse

/** Every call this app makes to the Authorization Server's OAuth endpoints. */
class AuthApi(private val http: HttpClient) {
    private val server = LabConfig.AUTH_SERVER

    suspend fun services(): List<LabService> {
        val response = http.send("GET", "$server/services")
        if (response.status != 200) throw LabError.from(response.status, response.json)
        val list = response.json.getJSONArray("services")
        return (0 until list.length()).map { i ->
            list.getJSONObject(i).run { LabService(getString("id"), getString("name"), getString("resource")) }
        }
    }

    // ── Sign in and sign up (no browser: first-party apps only) ─────────────

    suspend fun startSignIn(identifier: String, pkce: Pkce, resource: String) = challenge(
        "authorize-challenge",
        listOf(
            "client_id" to LabConfig.CLIENT_ID,
            "scope" to LabConfig.SCOPE,
            "code_challenge" to pkce.challenge,
            "code_challenge_method" to "S256",
            "resource" to resource, // which service the first access token is for
            "identifier" to identifier,
        ),
    )

    suspend fun register(name: String, identifier: String, password: String, pkce: Pkce, resource: String) = challenge(
        "register",
        listOfNotNull(
            "client_id" to LabConfig.CLIENT_ID,
            "scope" to LabConfig.SCOPE,
            "code_challenge" to pkce.challenge,
            "code_challenge_method" to "S256",
            "resource" to resource,
            "identifier" to identifier,
            "name" to name,
            password.takeIf { it.isNotEmpty() }?.let { "password" to it },
        ),
    )

    /** Any later round: method=password, password=… and so on. */
    suspend fun continueChallenge(authSession: String, form: List<Pair<String, String>>) =
        challenge("authorize-challenge", listOf("auth_session" to authSession) + form)

    private suspend fun challenge(path: String, form: List<Pair<String, String>>): ChallengeResult {
        val response = http.send("POST", "$server/$path", form)
        val json = response.json
        if (response.status == 200 && json.has("authorization_code")) return ChallengeResult.AuthorizationCode(json.getString("authorization_code"))
        if (json.optString("error") != "insufficient_authorization" || !json.has("auth_session")) {
            return ChallengeResult.Failed(LabError.from(response.status, json))
        }
        val methods = json.optJSONArray("methods")
        return ChallengeResult.NeedMore(
            ChallengeStep(
                authSession = json.getString("auth_session"),
                message = json.optString("error_description"),
                methods = if (methods == null) emptyList() else (0 until methods.length()).map { methods.getString(it) },
                method = json.optString("method").ifEmpty { null },
                sentTo = json.optString("sent_to").ifEmpty { null },
            ),
        )
    }

    /** Lab only: the messages a real server would have emailed or texted. */
    suspend fun outbox(ref: String): List<OutboxMessage> {
        val url = Uri.parse("$server/dev/outbox").buildUpon().appendQueryParameter("ref", ref).build().toString()
        val list = http.send("GET", url).json.optJSONArray("messages") ?: return emptyList()
        return (0 until list.length()).map { i ->
            list.getJSONObject(i).run { OutboxMessage(getString("channel"), optString("to").takeUnless { isNull("to") }, getString("text")) }
        }
    }

    // ── Token endpoint ──────────────────────────────────────────────────────

    suspend fun redeem(code: String, verifier: String) = token(
        "grant_type" to "authorization_code",
        "client_id" to LabConfig.CLIENT_ID,
        "code" to code,
        "code_verifier" to verifier,
    )

    /** RFC 6749 §6 + RFC 8707: a fresh access token for [resource], and a rotated refresh token. */
    suspend fun refresh(refreshToken: String, resource: String) = token(
        "grant_type" to "refresh_token",
        "client_id" to LabConfig.CLIENT_ID,
        "refresh_token" to refreshToken,
        "resource" to resource,
    )

    /** RFC 8693: swap a token for one service into a token for another. The SSO hop. */
    suspend fun exchange(subjectToken: String, resource: String) = token(
        "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id" to LabConfig.CLIENT_ID,
        "subject_token" to subjectToken,
        "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token",
        "resource" to resource,
    )

    /** RFC 7009. Revoking the refresh token ends the whole login, on every service. */
    suspend fun revoke(token: String) {
        http.send("POST", "$server/revoke", listOf("client_id" to LabConfig.CLIENT_ID, "token" to token))
    }

    private suspend fun token(vararg form: Pair<String, String>): TokenResponse {
        // Every token request carries a DPoP proof, so the tokens come back bound to the app's key.
        val response = http.send("POST", "$server/token", form.toList(), useDPoP = true)
        if (response.status != 200) throw LabError.from(response.status, response.json)
        return TokenResponse.from(response.json)
    }
}
