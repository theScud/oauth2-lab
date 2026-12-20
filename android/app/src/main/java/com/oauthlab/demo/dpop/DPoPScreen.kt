package com.oauthlab.demo.dpop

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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.oauthlab.demo.LabConfig
import com.oauthlab.demo.LabPage
import com.oauthlab.demo.section
import com.oauthlab.demo.shared.FlowLog
import com.oauthlab.demo.shared.HttpResponse
import com.oauthlab.demo.shared.Kind
import com.oauthlab.demo.shared.LabHttp
import com.oauthlab.demo.shared.flowLogItems
import com.oauthlab.demo.shared.runAuthorizationRequest
import com.oauthlab.demo.shared.tokenRequestForm
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Screen 2: the same login, but the token is bound to a key that only this app
 * holds (DPoP, RFC 9449). A stolen access token is useless on its own.
 */
class DPoPViewModel : ViewModel() {
    val log = FlowLog()
    var key by mutableStateOf<DPoPKey?>(null)
        private set
    var accessToken by mutableStateOf<String?>(null)
        private set
    var tokenType by mutableStateOf<String?>(null)
        private set
    var boundJkt by mutableStateOf<String?>(null)
        private set
    private var lastProof: Pair<String, String>? = null // (jwt, path), for the replay experiment

    init {
        generateNewKey()
    }

    fun generateNewKey() = viewModelScope.launch {
        key = withContext(Dispatchers.Default) { DPoPKey.generate() }
        if (accessToken != null) {
            log.add("New key generated", "The token is still bound to the OLD key's thumbprint. Try calling the API now.", Kind.ATTACK)
        }
    }

    fun logIn(context: Context) = viewModelScope.launch {
        val key = key ?: return@launch
        log.clear()
        accessToken = null
        val result = runAuthorizationRequest(context, log) ?: return@launch

        // ── Step 4: token request, with a proof of possession ─────────────
        val proof = key.proof("POST", LabConfig.tokenEndpoint)
        log.add("Step 4a · Sign a DPoP proof for the token request", proof.explained + "\n\nNo \"ath\" yet: there's no access token to point at.")
        val form = tokenRequestForm(result.code, result.verifier)
        log.add(
            "Step 4b · Exchange the code, with the proof in a DPoP header",
            "POST ${LabConfig.tokenEndpoint}\nDPoP: ${proof.jwt.take(40)}…\n\n${LabHttp.describe(form)}",
        )
        val response = log.send(LabConfig.tokenEndpoint, "POST", form, mapOf("DPoP" to proof.jwt)) ?: return@launch
        val token = response.json.optString("access_token")
        if (response.status != 200 || token.isEmpty()) {
            return@launch log.add("Token endpoint responded ${response.status}", LabHttp.pretty(response.json), Kind.FAILURE)
        }
        accessToken = token
        tokenType = response.json.optString("token_type")
        boundJkt = key.thumbprint
        log.add(
            "Step 5 · Token endpoint responded 200 ✅",
            LabHttp.pretty(response.json) + "\n\ntoken_type is \"$tokenType\", not \"Bearer\". The AS bound the token to\n" +
                "this app's key: jkt = SHA256(public key) = ${key.thumbprint}",
            Kind.SUCCESS,
        )
    }

    /** The proper way: a fresh proof, signed by our key, for this exact request. */
    fun callApi(path: String) = viewModelScope.launch {
        val (token, key) = (accessToken ?: return@launch) to (key ?: return@launch)
        val proof = key.proof("GET", url(path), token)
        lastProof = proof.jwt to path
        log.add("Step 6a · Sign a fresh proof for GET /$path", proof.explained + "\n\nath = BASE64URL(SHA256(access_token)) ties this proof to this token.")
        report(log.send(url(path), headers = mapOf("Authorization" to "DPoP $token", "DPoP" to proof.jwt)), expectSuccess = true)
    }

    fun attackerWithStolenToken() = viewModelScope.launch {
        val token = accessToken ?: return@launch
        val attackerKey = withContext(Dispatchers.Default) { DPoPKey.generate("oauthlab-attacker") }
        val proof = attackerKey.proof("GET", url("api/profile"), token)
        log.add("😈 Attacker uses the stolen token", "Signs a valid proof, but with the attacker's own key:\njkt ${attackerKey.thumbprint}", Kind.ATTACK)
        report(log.send(url("api/profile"), headers = mapOf("Authorization" to "DPoP $token", "DPoP" to proof.jwt)))
    }

    fun downgradeToBearer() = viewModelScope.launch {
        val token = accessToken ?: return@launch
        log.add("😈 Send the token as Bearer", "Authorization: Bearer ${token.take(12)}…  (no proof)", Kind.ATTACK)
        report(log.send(url("api/profile"), headers = mapOf("Authorization" to "Bearer $token")))
    }

    fun replayLastProof() = viewModelScope.launch {
        val token = accessToken ?: return@launch
        val (jwt, path) = lastProof ?: return@launch log.add("Call the API first", "There's no proof to replay yet.")
        log.add("😈 Replay the last proof", "Same DPoP header as the last call: same jti.", Kind.ATTACK)
        report(log.send(url(path), headers = mapOf("Authorization" to "DPoP $token", "DPoP" to jwt)))
    }

    fun proofForWrongUrl() = viewModelScope.launch {
        val (token, key) = (accessToken ?: return@launch) to (key ?: return@launch)
        val proof = key.proof("GET", url("api/notes"), token)
        log.add("😈 Use a proof made for /api/notes on /api/profile", "htu = ${url("api/notes")}", Kind.ATTACK)
        report(log.send(url("api/profile"), headers = mapOf("Authorization" to "DPoP $token", "DPoP" to proof.jwt)))
    }

    private fun url(path: String) = "${LabConfig.resourceServer}/$path"

    private fun report(response: HttpResponse?, expectSuccess: Boolean = false) {
        response ?: return
        val ok = response.status == 200
        log.add(
            "API responded ${response.status}" + if (!expectSuccess && !ok) " — blocked 🛡️" else "",
            LabHttp.describe(response),
            if (ok == expectSuccess) Kind.SUCCESS else Kind.FAILURE,
        )
    }
}

@Composable
fun DPoPScreen(modifier: Modifier, vm: DPoPViewModel = viewModel()) {
    val context = LocalContext.current
    LabPage("DPoP Demo", modifier) {
        section("This app's DPoP key", "ES256 (P-256) in the Android Keystore. The private key can't leave it.") {
            Column {
                Text("Thumbprint (jkt)")
                Text(vm.key?.thumbprint ?: "generating…", fontFamily = FontFamily.Monospace, color = Color.Gray)
                OutlinedButton({ vm.generateNewKey() }) { Text("Generate new key") }
            }
        }
        section("Login") {
            Button({ vm.logIn(context) }, enabled = vm.key != null) { Text("Log in with OAuth Lab (DPoP)") }
        }
        section("Access token") {
            val token = vm.accessToken
            if (token == null) {
                Text("None yet")
            } else {
                Column {
                    Text(token, fontFamily = FontFamily.Monospace)
                    Text("token_type: ${vm.tokenType}")
                    Text(
                        "Bound to jkt: ${vm.boundJkt}",
                        fontFamily = FontFamily.Monospace,
                        color = if (vm.boundJkt == vm.key?.thumbprint) Color.Gray else Color.Red,
                    )
                    Button({ vm.callApi("api/profile") }) { Text("GET /api/profile (with proof)") }
                    Button({ vm.callApi("api/notes") }) { Text("GET /api/notes (with proof)") }
                }
            }
        }
        section("Attacks", "Each should fail with 401. Read WWW-Authenticate in the log for the reason.") {
            val enabled = vm.accessToken != null
            Column {
                OutlinedButton({ vm.attackerWithStolenToken() }, enabled = enabled) { Text("Attacker uses the stolen token") }
                OutlinedButton({ vm.downgradeToBearer() }, enabled = enabled) { Text("Send the token as Bearer") }
                OutlinedButton({ vm.replayLastProof() }, enabled = enabled) { Text("Replay the last proof") }
                OutlinedButton({ vm.proofForWrongUrl() }, enabled = enabled) { Text("Proof made for another URL") }
            }
        }
        flowLogItems(vm.log, "Tap “Log in with OAuth Lab (DPoP)” to start.")
    }
}
