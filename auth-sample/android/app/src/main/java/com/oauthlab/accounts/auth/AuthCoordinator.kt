package com.oauthlab.accounts.auth

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.oauthlab.accounts.core.ChallengeResult
import com.oauthlab.accounts.core.ChallengeStep
import com.oauthlab.accounts.core.LabError
import com.oauthlab.accounts.core.OutboxMessage
import com.oauthlab.accounts.core.TokenResponse

/**
 * Sign-in and sign-up as a back stack of routes. Each step is one round of
 * /authorize-challenge or /register; the server decides what comes next, and
 * this coordinator turns its answer into the next screen.
 */
class AuthCoordinator(
    private val api: AuthApi,
    private val resource: () -> String,
    private val onSignedIn: (TokenResponse, String) -> Unit,
) {
    sealed interface Route {
        data object Identifier : Route
        data object Methods : Route
        data object Password : Route
        data class Code(val kind: CodeKind) : Route
        data object Register : Route
    }

    enum class CodeKind(val method: String) { EMAIL("email_otp"), SMS("sms_otp"), TOTP("totp"), VERIFY("verify") }

    /** Empty = the welcome screen. */
    val backStack = mutableStateListOf<Route>()
    var identifier by mutableStateOf("")
    var methods by mutableStateOf(emptyList<String>())
        private set
    var step by mutableStateOf<ChallengeStep?>(null)
        private set
    var error by mutableStateOf<String?>(null)
    var isWorking by mutableStateOf(false)
        private set

    private var authSession: String? = null
    private var pkce = Pkce()
    private var attemptResource = ""

    // ── Entry points ────────────────────────────────────────────────────────

    fun showSignIn() = restartWith(Route.Identifier, null)

    fun showRegister() = restartWith(Route.Register, null)

    fun back() {
        if (backStack.isNotEmpty()) backStack.removeAt(backStack.lastIndex)
        error = null
    }

    // ── Sign in ─────────────────────────────────────────────────────────────

    suspend fun submitIdentifier() = run(null) {
        beginAttempt()
        api.startSignIn(identifier.trim(), pkce, attemptResource)
    }

    suspend fun choose(method: String) {
        if (method == "password") {
            error = null
            backStack.add(Route.Password)
            return
        }
        // email_otp / sms_otp: the first call (no code) makes the server send one.
        send(listOf("method" to method), if (method == "email_otp") CodeKind.EMAIL else CodeKind.SMS)
    }

    suspend fun submitPassword(password: String) = send(listOf("method" to "password", "password" to password), null)

    suspend fun submitCode(code: String, kind: CodeKind) = send(listOf("method" to kind.method, "code" to code), null)

    suspend fun resendCode(kind: CodeKind) = send(listOf("method" to if (kind == CodeKind.VERIFY) "resend" else kind.method), kind)

    // ── Sign up ─────────────────────────────────────────────────────────────

    suspend fun register(name: String, identifier: String, password: String) = run(CodeKind.VERIFY) {
        this.identifier = identifier
        beginAttempt()
        api.register(name.trim(), identifier.trim(), password, pkce, attemptResource)
    }

    /** Lab only: what would have been emailed or texted for this attempt. */
    suspend fun outbox(): List<OutboxMessage> = authSession?.let { runCatching { api.outbox(it) }.getOrNull() }.orEmpty()

    // ── Plumbing ────────────────────────────────────────────────────────────

    private fun beginAttempt() {
        pkce = Pkce() // fresh verifier for every attempt
        attemptResource = resource()
        authSession = null
    }

    private suspend fun send(form: List<Pair<String, String>>, codeKind: CodeKind?) {
        val session = authSession ?: return restartWith(backStack.firstOrNull() ?: Route.Identifier, "Start again.")
        run(codeKind) { api.continueChallenge(session, form) }
    }

    private suspend fun run(codeKind: CodeKind?, call: suspend () -> ChallengeResult) {
        isWorking = true
        error = null
        try {
            handle(call(), codeKind)
        } catch (e: LabError) {
            error = e.display
        } finally {
            isWorking = false
        }
    }

    /** The server's answer decides the next screen. */
    private suspend fun handle(result: ChallengeResult, codeKind: CodeKind?) {
        when (result) {
            is ChallengeResult.AuthorizationCode -> {
                // Same token request as a browser login, minus redirect_uri.
                onSignedIn(api.redeem(result.code, pkce.verifier), attemptResource)
            }
            is ChallengeResult.NeedMore -> {
                val next = result.step
                authSession = next.authSession
                step = next
                when {
                    next.methods == listOf("totp") -> show(Route.Code(CodeKind.TOTP)) // first factor ok; authenticator needed
                    codeKind != null && next.method != null -> show(Route.Code(codeKind)) // a code was just sent
                    else -> {
                        methods = next.methods
                        show(Route.Methods)
                    }
                }
            }
            is ChallengeResult.Failed ->
                if (result.error.code == "invalid_session") {
                    restartWith(backStack.firstOrNull() ?: Route.Identifier, result.error.message)
                } else {
                    error = result.error.display
                }
        }
    }

    private fun show(route: Route) {
        if (backStack.lastOrNull() != route) backStack.add(route)
    }

    private fun restartWith(route: Route, message: String?) {
        authSession = null
        step = null
        methods = emptyList()
        backStack.clear()
        backStack.add(route)
        error = message
    }
}
