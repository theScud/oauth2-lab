package com.oauthlab.demo.shared

import android.content.Context
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent
import com.oauthlab.demo.LabConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred

/**
 * Hands the redirect back from MainActivity (which receives the
 * com.oauthlab.demo:/callback intent) to the flow waiting for it.
 */
object AuthCallback {
    private var pending: CompletableDeferred<Uri>? = null

    fun expect(): CompletableDeferred<Uri> {
        pending?.cancel() // starting a new login abandons the previous one
        return CompletableDeferred<Uri>().also { pending = it }
    }

    fun deliver(uri: Uri) {
        pending?.complete(uri)
        pending = null
    }
}

data class AuthorizationResult(val code: String, val verifier: String)

/**
 * Steps 1–3, shared by the PKCE and DPoP tabs: build the authorization request,
 * open it in a Custom Tab, and wait for the redirect back.
 */
suspend fun runAuthorizationRequest(context: Context, log: FlowLog): AuthorizationResult? {
    // ── Step 1: PKCE pair + state ─────────────────────────────────────────
    val verifier = Pkce.makeVerifier()
    val challenge = Pkce.challenge(verifier)
    val state = randomBase64Url(16)
    log.add(
        "Step 1 · Make a PKCE pair and a state",
        """
        code_verifier  = $verifier   (secret, stays in this app)
        code_challenge = $challenge   (= BASE64URL(SHA256(verifier)))
        state          = $state   (to match the response to this request)
        """.trimIndent(),
    )

    // ── Step 2: open the AS's login page in a Custom Tab ──────────────────
    val params = listOf(
        "response_type" to "code",
        "client_id" to LabConfig.CLIENT_ID,
        "redirect_uri" to LabConfig.REDIRECT_URI,
        "scope" to LabConfig.SCOPE,
        "state" to state,
        "code_challenge" to challenge,
        "code_challenge_method" to "S256",
    )
    val url = Uri.parse(LabConfig.authorizationEndpoint).buildUpon()
        .apply { params.forEach { (k, v) -> appendQueryParameter(k, v) } }
        .build()
    log.add(
        "Step 2 · Open the authorization request in a Custom Tab",
        "GET ${LabConfig.authorizationEndpoint}\n${LabHttp.describe(params)}\n\n" + """
        A Custom Tab is the real browser (Chrome) drawn over the app. The app can't
        read what you type there: your password goes to the AS only. No client_secret
        anywhere: this app is a public client.
        """.trimIndent(),
    )
    val callback = AuthCallback.expect()
    CustomTabsIntent.Builder().build().launchUrl(context, url)

    // ── Step 3: the AS redirects to com.oauthlab.demo:/callback ───────────
    val redirect = try {
        callback.await()
    } catch (e: CancellationException) {
        log.add("Abandoned", "A new login started before this one finished.", Kind.FAILURE)
        return null
    }
    log.add("Step 3 · Redirect received", redirect.toString().replace("?", "\n?").replace("&", "\n&"))

    redirect.getQueryParameter("error")?.let { error ->
        log.add("AS returned an error", "$error: ${redirect.getQueryParameter("error_description")}", Kind.FAILURE)
        return null
    }
    if (redirect.getQueryParameter("state") != state) {
        log.add("state mismatch!", "This response isn't for the request we made: possible CSRF. Stopping.", Kind.FAILURE)
        return null
    }
    val code = redirect.getQueryParameter("code") ?: return null.also { log.add("No code in redirect", "", Kind.FAILURE) }
    log.add("state matches ✓", "code = $code\nAlone, the code is useless: redeeming it needs the code_verifier.", Kind.SUCCESS)
    return AuthorizationResult(code, verifier)
}

fun tokenRequestForm(code: String, verifier: String) = listOf(
    "grant_type" to "authorization_code",
    "code" to code,
    "redirect_uri" to LabConfig.REDIRECT_URI,
    "client_id" to LabConfig.CLIENT_ID,
    "code_verifier" to verifier,
)
