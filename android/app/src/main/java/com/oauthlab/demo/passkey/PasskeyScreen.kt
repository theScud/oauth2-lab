package com.oauthlab.demo.passkey

import android.content.Context
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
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
import com.oauthlab.demo.shared.base64Url
import com.oauthlab.demo.shared.decodeBase64Url
import com.oauthlab.demo.shared.flowLogItems
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

/**
 * Screen 3: log in with a passkey, natively. No web page, no client secret, no password.
 *
 * Built on draft-ietf-oauth-first-party-apps. Allowed only because this app and the
 * AS belong to the same organisation; a third-party app must use the browser (PKCE tab).
 *
 *   1. POST /authorize-challenge (client_id, scope, PKCE)  -> "insufficient_authorization" + passkey challenge
 *   2. Screen lock / fingerprint: the passkey signs the challenge
 *   3. POST /authorize-challenge (auth_session + signature) -> authorization_code
 *   4. POST /token               (code + code_verifier)     -> access token
 */
class PasskeyViewModel : ViewModel() {
    val log = FlowLog()
    var username by mutableStateOf("alice")
    var password by mutableStateOf("wonderland")
    var accessToken by mutableStateOf<String?>(null)
        private set

    private fun endpoint(path: String) = "${LabConfig.PASSKEY_AUTH_SERVER}/$path"

    // ── Registration (once per account) ─────────────────────────────────────

    fun registerPasskey(context: Context) = viewModelScope.launch {
        log.clear()
        // R1: prove who you are, get a challenge
        log.add(
            "R1 · Ask the AS for registration options",
            "POST ${endpoint("passkey/register/options")}\n" +
                LabHttp.describe(listOf("username" to username, "password" to "••••••")) +
                "\n\nA passkey is added to an account that already exists, so we prove who we\n" +
                "are once. After this, the password is never needed again.",
        )
        val options = log.send(endpoint("passkey/register/options"), "POST", listOf("username" to username, "password" to password))
            ?: return@launch
        if (options.status != 200) {
            return@launch log.add("AS responded ${options.status}", LabHttp.pretty(options.json), Kind.FAILURE)
        }
        log.add(
            "R2 · AS responded 200",
            LabHttp.pretty(options.json) + "\n\nrp.id     = the domain this passkey will belong to\n" +
                "user.id   = opaque account id stored inside the passkey\n" +
                "challenge = random bytes, so the reply can't be a replay",
        )

        // R3: Credential Manager makes a key pair (Google Password Manager stores it).
        // Its input is the same JSON a website passes to navigator.credentials.create().
        val rp = options.json.getJSONObject("rp")
        val user = options.json.getJSONObject("user")
        val requestJson = JSONObject()
            .put("challenge", options.json.getString("challenge"))
            .put("rp", JSONObject().put("id", rp.getString("id")).put("name", rp.getString("name")))
            .put(
                "user",
                JSONObject()
                    .put("id", user.getString("id").base64Url()) // WebAuthn JSON wants the handle's bytes, base64url
                    .put("name", user.getString("name"))
                    .put("displayName", user.getString("name")),
            )
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("authenticatorSelection", JSONObject().put("residentKey", "required").put("userVerification", "required"))
            .put("attestation", "none")
            .put("timeout", 120_000)
        val registration = try {
            CredentialManager.create(context)
                .createCredential(context, CreatePublicKeyCredentialRequest(requestJson.toString())) as CreatePublicKeyCredentialResponse
        } catch (e: CreateCredentialCancellationException) {
            return@launch log.add("Cancelled", "The passkey sheet was dismissed.", Kind.FAILURE)
        } catch (e: CreateCredentialException) {
            return@launch logPasskeyError(e.type, e.message)
        }
        val response = JSONObject(registration.registrationResponseJson)
        val credential = response.getJSONObject("response")
        val clientData = String(credential.getString("clientDataJSON").decodeBase64Url())
        log.add(
            "R3 · Screen lock ✓ — a new key pair was made",
            "credential id     = ${response.getString("rawId")}\n" +
                "clientDataJSON    = $clientData\n" +
                "attestationObject = CBOR containing the PUBLIC key\n\n" +
                "Note the origin: android:apk-key-hash:… names THIS app by its signing\n" +
                "certificate. The AS accepts it because it lists that certificate in\n" +
                "/.well-known/assetlinks.json. The private key never leaves the device.",
            Kind.SUCCESS,
        )

        // R4: send the public key to the AS
        val form = listOf(
            "registration_session" to options.json.getString("registration_session"),
            "credential_id" to response.getString("rawId"),
            "client_data_json" to credential.getString("clientDataJSON"),
            "attestation_object" to credential.getString("attestationObject"),
        )
        log.add("R4 · Send the public key to the AS", "POST ${endpoint("passkey/register")}\n" + LabHttp.describe(form.map { it.first to it.second.take(32) + "…" }))
        val stored = log.send(endpoint("passkey/register"), "POST", form) ?: return@launch
        if (stored.status == 200) {
            log.add("R5 · Passkey registered ✅", LabHttp.pretty(stored.json) + "\n\nNow tap “Sign in with passkey”.", Kind.SUCCESS)
        } else {
            log.add("AS rejected the passkey (${stored.status})", LabHttp.pretty(stored.json), Kind.FAILURE)
        }
    }

    // ── Login ───────────────────────────────────────────────────────────────

    fun signIn(context: Context) = viewModelScope.launch {
        log.clear()
        accessToken = null

        // Step 1: ask to sign in, with PKCE
        val verifier = Pkce.makeVerifier()
        val start = listOf(
            "client_id" to LabConfig.CLIENT_ID,
            "scope" to LabConfig.SCOPE,
            "code_challenge" to Pkce.challenge(verifier),
            "code_challenge_method" to "S256",
        )
        log.add(
            "Step 1 · Start: POST /authorize-challenge",
            "POST ${endpoint("authorize-challenge")}\n${LabHttp.describe(start)}\n\n" +
                "Like GET /authorize, but called directly by the app: no browser, no\n" +
                "redirect_uri, no client_secret. PKCE still ties the code to this app instance.",
        )
        val first = log.send(endpoint("authorize-challenge"), "POST", start) ?: return@launch
        if (first.json.optString("error") != "insufficient_authorization") {
            return@launch log.add("AS responded ${first.status}", LabHttp.pretty(first.json), Kind.FAILURE)
        }
        val passkey = first.json.getJSONObject("passkey")
        log.add(
            "Step 2 · AS responded ${first.status}: insufficient_authorization",
            LabHttp.pretty(first.json) + "\n\nNot a failure: \"I need the user to authenticate first\".\n" +
                "auth_session = this login attempt (single use)\npasskey      = sign this challenge",
        )

        // Step 3: the passkey signs the challenge
        val requestJson = JSONObject()
            .put("challenge", passkey.getString("challenge"))
            .put("rpId", passkey.getString("rp_id"))
            .put("userVerification", "required")
            .put("timeout", 120_000)
        val assertion = try {
            val result = CredentialManager.create(context)
                .getCredential(context, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson.toString()))))
            JSONObject((result.credential as PublicKeyCredential).authenticationResponseJson)
        } catch (e: GetCredentialCancellationException) {
            return@launch log.add("Cancelled", "The passkey sheet was dismissed.", Kind.FAILURE)
        } catch (e: NoCredentialException) {
            return@launch log.add("No passkey", "This device has no passkey for ${passkey.getString("rp_id")} yet: create one first.", Kind.FAILURE)
        } catch (e: GetCredentialException) {
            return@launch logPasskeyError(e.type, e.message)
        }
        val signed = assertion.getJSONObject("response")
        log.add(
            "Step 3 · Screen lock ✓ — the passkey signed the challenge",
            "credential id     = ${assertion.getString("rawId")}\n" +
                "clientDataJSON    = ${String(signed.getString("clientDataJSON").decodeBase64Url())}\n" +
                "authenticatorData = SHA256(rp id) | flags | counter\n" +
                "signature         = ECDSA P-256 over authenticatorData + SHA256(clientDataJSON)\n\n" +
                "Android wrote clientDataJSON, not this app. A phishing app signed with another\n" +
                "key gets a different origin, which the AS rejects.",
            Kind.SUCCESS,
        )

        // Step 4: hand the signature to the AS
        val finish = listOf(
            "auth_session" to first.json.getString("auth_session"),
            "credential_id" to assertion.getString("rawId"),
            "client_data_json" to signed.getString("clientDataJSON"),
            "authenticator_data" to signed.getString("authenticatorData"),
            "signature" to signed.getString("signature"),
            "user_handle" to String(signed.optString("userHandle").decodeBase64Url()),
        )
        log.add("Step 4 · Finish: POST /authorize-challenge with the assertion", LabHttp.describe(finish.map { it.first to it.second.take(32) + "…" }))
        val second = log.send(endpoint("authorize-challenge"), "POST", finish) ?: return@launch
        val code = second.json.optString("authorization_code")
        if (second.status != 200 || code.isEmpty()) {
            return@launch log.add("AS responded ${second.status}", LabHttp.pretty(second.json), Kind.FAILURE)
        }
        log.add(
            "Step 5 · AS verified the signature → authorization code",
            LabHttp.pretty(second.json) + "\n\nSame kind of code as the browser flow, in a response body instead of a redirect.",
            Kind.SUCCESS,
        )

        // Step 6: the ordinary token request (no redirect_uri: there was none)
        val tokenForm = listOf(
            "grant_type" to "authorization_code",
            "client_id" to LabConfig.CLIENT_ID,
            "code" to code,
            "code_verifier" to verifier,
        )
        log.add("Step 6 · Exchange the code: POST /token", LabHttp.describe(tokenForm))
        val token = log.send(endpoint("token"), "POST", tokenForm) ?: return@launch
        if (token.status != 200) return@launch log.add("Token endpoint responded ${token.status}", LabHttp.pretty(token.json), Kind.FAILURE)
        accessToken = token.json.getString("access_token")
        log.add("Step 7 · Access token ✅", LabHttp.pretty(token.json) + "\n\nSigned in with: no web page, no password, no client secret.", Kind.SUCCESS)
    }

    fun callApi(path: String) = viewModelScope.launch {
        val token = accessToken ?: return@launch
        log.add("GET /$path", "Authorization: Bearer ${token.take(12)}…")
        val response = log.send("${LabConfig.PASSKEY_RESOURCE_SERVER}/$path", headers = mapOf("Authorization" to "Bearer $token")) ?: return@launch
        log.add("API responded ${response.status}", LabHttp.describe(response), if (response.status == 200) Kind.SUCCESS else Kind.FAILURE)
    }

    private fun logPasskeyError(type: String, message: CharSequence?) = log.add(
        "Passkey error",
        "$type\n$message\n\nChecklist:\n" +
            " • Emulator: a Google Play image, signed in to a Google account, with a screen lock set\n" +
            " • ${LabConfig.PASSKEY_AUTH_SERVER}/.well-known/assetlinks.json lists\n" +
            "   com.oauthlab.demo with this app's signing certificate (render.yaml ANDROID_APPS)",
        Kind.FAILURE,
    )
}

@Composable
fun PasskeyScreen(modifier: Modifier, vm: PasskeyViewModel = viewModel()) {
    val context = LocalContext.current
    LabPage("Passkey Demo", modifier) {
        section("1 · One-time setup", "Proves who you are with the lab password once, then saves a passkey in Google Password Manager.") {
            Column {
                OutlinedTextField(vm.username, { vm.username = it }, label = { Text("Username") }, singleLine = true)
                OutlinedTextField(
                    vm.password, { vm.password = it }, label = { Text("Password") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                )
                Button({ vm.registerPasskey(context) }) { Text("Create a passkey for this account") }
            }
        }
        section("2 · Sign in", "Native: no web page, no password, no client secret. Uses the hosted lab servers.") {
            Button({ vm.signIn(context) }) { Text("Sign in with passkey") }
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
        flowLogItems(vm.log, "Create a passkey (once), then sign in with it.")
    }
}
