package com.oauthlab.demo.pkce

import android.content.Context
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.oauthlab.demo.LabConfig
import com.oauthlab.demo.LabPage
import com.oauthlab.demo.section
import com.oauthlab.demo.shared.FlowLog
import com.oauthlab.demo.shared.Kind
import com.oauthlab.demo.shared.LabHttp
import com.oauthlab.demo.shared.Pkce
import com.oauthlab.demo.shared.flowLogItems
import com.oauthlab.demo.shared.runAuthorizationRequest
import com.oauthlab.demo.shared.tokenRequestForm
import kotlinx.coroutines.launch

/** Screen 1: authorization code + PKCE, bearer tokens. And what PKCE stops. */
class PkceViewModel : ViewModel() {
    enum class Mode { NORMAL, STOLEN_CODE, WRONG_VERIFIER }

    val log = FlowLog()
    var accessToken by mutableStateOf<String?>(null)
        private set
    private var lastTokenRequest: List<Pair<String, String>>? = null

    fun logIn(context: Context, mode: Mode) = viewModelScope.launch {
        log.clear()
        accessToken = null
        val result = runAuthorizationRequest(context, log) ?: return@launch

        // ── Step 4: the token request ─────────────────────────────────────
        val form = when (mode) {
            Mode.NORMAL -> tokenRequestForm(result.code, result.verifier)
            Mode.STOLEN_CODE -> tokenRequestForm(result.code, "").filter { it.first != "code_verifier" }.also {
                log.add(
                    "😈 A malicious app grabbed the code",
                    "It registered the same URL scheme and got the redirect. It has the code,\n" +
                        "but not the code_verifier, which never left the real app.",
                    Kind.ATTACK,
                )
            }
            Mode.WRONG_VERIFIER -> tokenRequestForm(result.code, Pkce.makeVerifier()).also {
                log.add("😈 Guessing the verifier", "Sending a random code_verifier instead of the real one.", Kind.ATTACK)
            }
        }
        lastTokenRequest = form
        log.add("Step 4 · Exchange the code: POST /token", "POST ${LabConfig.tokenEndpoint}\n${LabHttp.describe(form)}")
        val response = log.send(LabConfig.tokenEndpoint, "POST", form) ?: return@launch
        val token = response.json.optString("access_token")
        if (response.status == 200 && token.isNotEmpty()) {
            accessToken = token
            log.add(
                "Step 5 · Token endpoint responded 200 ✅",
                LabHttp.pretty(response.json) + "\n\nThe AS checked SHA256(code_verifier) == code_challenge from step 1.",
                Kind.SUCCESS,
            )
        } else {
            log.add("Token endpoint responded ${response.status}", LabHttp.pretty(response.json), Kind.FAILURE)
            if (mode != Mode.NORMAL) log.add("Attack stopped by PKCE 🛡️", "And the code is now burned: codes are single use.", Kind.SUCCESS)
        }
    }

    /** Send the same token request again: codes are single use. */
    fun replayCode() = viewModelScope.launch {
        val form = lastTokenRequest ?: return@launch
        log.add("😈 Replay the same code", LabHttp.describe(form), Kind.ATTACK)
        val response = log.send(LabConfig.tokenEndpoint, "POST", form) ?: return@launch
        log.add("Token endpoint responded ${response.status}", LabHttp.pretty(response.json), if (response.status == 200) Kind.FAILURE else Kind.SUCCESS)
    }

    fun callApi(path: String) = viewModelScope.launch {
        val token = accessToken ?: return@launch
        log.add("Step 6 · GET /$path", "Authorization: Bearer ${token.take(12)}…\n\nA bearer token: whoever holds it can use it.")
        val response = log.send("${LabConfig.resourceServer}/$path", headers = mapOf("Authorization" to "Bearer $token")) ?: return@launch
        log.add("API responded ${response.status}", LabHttp.describe(response), if (response.status == 200) Kind.SUCCESS else Kind.FAILURE)
    }
}

@Composable
fun PkceScreen(modifier: Modifier, vm: PkceViewModel = viewModel()) {
    val context = LocalContext.current
    LabPage("PKCE Demo", modifier) {
        section("Login", "Public client: client_id only, no secret. Opens the AS's page in a Custom Tab.") {
            Column {
                Button({ vm.logIn(context, PkceViewModel.Mode.NORMAL) }) { Text("Log in with OAuth Lab") }
                OutlinedButton({ vm.logIn(context, PkceViewModel.Mode.STOLEN_CODE) }) { Text("Attack: code stolen, no verifier") }
                OutlinedButton({ vm.logIn(context, PkceViewModel.Mode.WRONG_VERIFIER) }) { Text("Attack: wrong code_verifier") }
                OutlinedButton({ vm.replayCode() }) { Text("Attack: replay the last code") }
            }
        }
        section("Access token") {
            val token = vm.accessToken
            if (token == null) {
                Text("None yet")
            } else {
                Column {
                    Text(token, fontFamily = FontFamily.Monospace)
                    Button({ vm.callApi("api/profile") }) { Text("GET /api/profile") }
                    Button({ vm.callApi("api/notes") }) { Text("GET /api/notes") }
                }
            }
        }
        flowLogItems(vm.log, "Tap “Log in with OAuth Lab” to start.")
    }
}
