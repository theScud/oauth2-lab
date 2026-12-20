package com.oauthlab.demo.shared

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

data class HttpResponse(val status: Int, val json: JSONObject, val wwwAuthenticate: String?)

/** Small HTTP and formatting helpers shared by all three screens. */
object LabHttp {
    suspend fun send(
        url: String,
        method: String = "GET",
        form: List<Pair<String, String>>? = null,
        headers: Map<String, String> = emptyMap(),
    ): HttpResponse = withContext(Dispatchers.IO) {
        val connection = URL(url).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = method
            connection.connectTimeout = 70_000 // the free Render servers take ~50 s to wake up
            connection.readTimeout = 70_000
            headers.forEach { (name, value) -> connection.setRequestProperty(name, value) }
            if (form != null) {
                // application/x-www-form-urlencoded, as OAuth endpoints expect (RFC 6749 §4.1.3)
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                connection.outputStream.use { it.write(formBody(form).toByteArray()) }
            }
            val status = connection.responseCode
            val body = (if (status >= 400) connection.errorStream else connection.inputStream)
                ?.bufferedReader()?.use { it.readText() }.orEmpty()
            HttpResponse(
                status = status,
                json = runCatching { JSONObject(body) }.getOrElse { JSONObject() },
                wwwAuthenticate = connection.getHeaderField("WWW-Authenticate"),
            )
        } finally {
            connection.disconnect()
        }
    }

    private fun formBody(pairs: List<Pair<String, String>>) =
        pairs.joinToString("&") { (k, v) -> "${encode(k)}=${encode(v)}" }

    private fun encode(s: String) = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    fun describe(pairs: List<Pair<String, String>>) =
        pairs.joinToString("\n") { (k, v) -> "  ${k.padEnd(22)} = $v" }

    fun pretty(json: JSONObject): String = json.toString(2).replace("\\/", "/")

    /** "WWW-Authenticate: …" line plus the JSON body, for logging API responses. */
    fun describe(response: HttpResponse) =
        (response.wwwAuthenticate?.let { "WWW-Authenticate: $it\n\n" } ?: "") + pretty(response.json)
}
