package com.oauthlab.accounts.core

import androidx.compose.runtime.mutableStateListOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.oauthlab.accounts.auth.DPoPKey
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

/** Every request the app makes, for the Tokens screen. */
class NetworkLog {
    data class Entry(val id: Long, val request: String, val status: Int, val response: String)

    val entries = mutableStateListOf<Entry>()
    private var nextId = 0L

    fun add(request: String, status: Int, response: String) {
        entries.add(0, Entry(nextId++, request, status, response))
        if (entries.size > 100) entries.removeAt(entries.lastIndex)
    }
}

class HttpResponse(val status: Int, val body: String) {
    val json: JSONObject by lazy { runCatching { JSONObject(body) }.getOrElse { JSONObject() } }
}

/** Form-encoded requests, as OAuth endpoints expect, logged to the NetworkLog. */
class HttpClient(val log: NetworkLog, private val dpop: DPoPKey) {
    private val client = OkHttpClient.Builder()
        .callTimeout(70, TimeUnit.SECONDS) // the free Render servers take ~50 s to wake up
        .readTimeout(70, TimeUnit.SECONDS)
        .build()

    /**
     * [bearer]: an access token to send. [useDPoP]: sign a proof with the app's key and
     * send the token as `Authorization: DPoP` (RFC 9449). Token-endpoint calls set
     * [useDPoP] without a bearer, so the server binds the tokens it issues to this key.
     */
    suspend fun send(
        method: String,
        url: String,
        form: List<Pair<String, String>>? = null,
        bearer: String? = null,
        useDPoP: Boolean = false,
    ): HttpResponse {
        val body = form?.let { pairs -> FormBody.Builder().apply { pairs.forEach { (k, v) -> add(k, v) } }.build() }
        val request = Request.Builder().url(url).method(method, body)
            .apply {
                if (bearer != null) header("Authorization", "${if (useDPoP) "DPoP" else "Bearer"} $bearer")
                if (useDPoP) header("DPoP", dpop.proof(method, url, bearer))
            }
            .build()
        val description = describe(method, url, form, bearer, useDPoP)
        return try {
            withContext(Dispatchers.IO) {
                client.newCall(request).execute().use { HttpResponse(it.code, it.body?.string().orEmpty()) }
            }.also { log.add(description, it.status, pretty(it.body)) }
        } catch (e: IOException) {
            log.add(description, 0, e.toString())
            throw LabError("network", "Can't reach the lab server ($e). The hosted servers sleep when idle: try again in a minute.")
        }
    }

    private fun describe(method: String, url: String, form: List<Pair<String, String>>?, bearer: String?, useDPoP: Boolean) = buildString {
        append("$method $url")
        if (bearer != null) append("\nAuthorization: ${if (useDPoP) "DPoP" else "Bearer"} ${bearer.take(10)}…")
        if (useDPoP) append("\nDPoP: <proof signed by the app's key>")
        form?.forEach { (k, v) ->
            // Secrets stay out of the log, even a debug one.
            append("\n  $k = ${if (k == "password") "••••••" else if (v.length > 40) v.take(16) + "…" else v}")
        }
    }

    private fun pretty(body: String) = runCatching { JSONObject(body).toString(2).replace("\\/", "/") }.getOrDefault(body)
}
