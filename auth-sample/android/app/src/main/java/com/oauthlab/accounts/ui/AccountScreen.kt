package com.oauthlab.accounts.ui

import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.oauthlab.accounts.AppCoordinator
import com.oauthlab.accounts.LabConfig
import com.oauthlab.accounts.core.Account
import com.oauthlab.accounts.core.LabError
import com.oauthlab.accounts.core.OutboxMessage
import kotlinx.coroutines.launch

/**
 * The AS's account API: contacts and the authenticator app. Uses a token for the
 * account resource, which no notes service would accept, and vice versa.
 */
private class AccountApi(private val app: AppCoordinator) {
    private val resource = LabConfig.ACCOUNT_RESOURCE
    private fun url(path: String) = "${LabConfig.AUTH_SERVER}/$path"

    suspend fun load() = Account.from(app.api.call("GET", url("account"), resource))

    /** Returns (verification_id, sent_to). */
    suspend fun addContact(value: String) =
        app.api.call("POST", url("account/contact"), resource, listOf("value" to value)).let { it.getString("verification_id") to it.getString("sent_to") }

    suspend fun verifyContact(id: String, code: String) =
        Account.from(app.api.call("POST", url("account/contact/verify"), resource, listOf("verification_id" to id, "code" to code)))

    suspend fun outbox(id: String): List<OutboxMessage> = runCatching { app.auth.outbox(id) }.getOrDefault(emptyList())

    /** Returns (secret, otpauth_uri). */
    suspend fun setUpTotp() =
        app.api.call("POST", url("account/totp/setup"), resource, emptyList()).let { it.getString("secret") to it.getString("otpauth_uri") }

    suspend fun confirmTotp(code: String, disable: Boolean) =
        Account.from(app.api.call("POST", url(if (disable) "account/totp/disable" else "account/totp/confirm"), resource, listOf("code" to code)))
}

@Composable
fun AccountScreen(app: AppCoordinator) = Screen {
    val scope = rememberCoroutineScope()
    val api = remember { AccountApi(app) }
    var account by remember { mutableStateOf<Account?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var contactKind by remember { mutableStateOf<String?>(null) }
    var totpOpen by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        try {
            account = api.load()
        } catch (e: LabError) {
            error = e.display
        }
    }

    Title("Account")
    ErrorText(error)
    account?.let { a ->
        Text("Name: ${a.name}")
        Note("Account id (sub): ${a.sub}")
        Text("Password: ${if (a.hasPassword) "set" else "none (passwordless)"}")

        Text("Sign-in addresses")
        ContactRow("Email", a.email, a.emailVerified) { contactKind = "email" }
        ContactRow("Phone", a.phone, a.phoneVerified) { contactKind = "phone" }
        Note("Verified addresses can receive sign-in codes.")

        Text("Authenticator app: ${if (a.totpEnabled) "on" else "off"}")
        OutlinedButton(onClick = { totpOpen = true }) { Text(if (a.totpEnabled) "Turn off…" else "Set up…") }
        Note("When on, every sign-in with a password or a code also asks for the authenticator's code: a second factor.")
    }

    Button(onClick = { app.signOut() }, modifier = Modifier.fillMaxWidth()) { Text("Sign out") }
    Note("Revokes the refresh token at the server, which ends the session for every service, and deletes it from this device.")

    contactKind?.let { kind ->
        ContactDialog(api, kind, onDismiss = { contactKind = null }) {
            account = it
            contactKind = null
        }
    }
    if (totpOpen) {
        TotpDialog(api, enabled = account?.totpEnabled == true, onDismiss = { totpOpen = false }) {
            account = it
            totpOpen = false
        }
    }
}

@Composable
private fun ContactRow(title: String, value: String?, verified: Boolean, onEdit: () -> Unit) = Row {
    Text(
        "$title: ${value ?: "not set"}" + if (value != null) (if (verified) "  ✓ verified" else "  ⚠ unverified") else "",
        Modifier.weight(1f),
    )
    TextButton(onClick = onEdit) { Text(if (value == null) "Add" else "Change") }
}

/** Add or change an email/phone: send a code, enter it. */
@Composable
private fun ContactDialog(api: AccountApi, kind: String, onDismiss: () -> Unit, onDone: (Account) -> Unit) {
    val scope = rememberCoroutineScope()
    var value by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var verification by remember { mutableStateOf<Pair<String, String>?>(null) }
    var inbox by remember { mutableStateOf(emptyList<OutboxMessage>()) }
    var error by remember { mutableStateOf<String?>(null) }

    fun attempt(block: suspend () -> Unit) = scope.launch {
        try {
            block()
            error = null
        } catch (e: LabError) {
            error = e.display
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (kind == "email") "Email" else "Phone") },
        text = {
            Stack {
                val v = verification
                if (v == null) {
                    Field(value, { value = it }, if (kind == "email") "New email" else "New phone, e.g. +15550123456",
                        if (kind == "email") KeyboardType.Email else KeyboardType.Phone)
                } else {
                    Note("Code sent to ${v.second}")
                    Field(code, { code = it.filter(Char::isDigit).take(6) }, "6-digit code", KeyboardType.NumberPassword)
                    DevInbox(inbox, onUse = { code = it }, onRefresh = { attempt { inbox = api.outbox(v.first) } })
                }
                ErrorText(error)
            }
        },
        confirmButton = {
            val v = verification
            if (v == null) {
                TextButton(onClick = { attempt { verification = api.addContact(value.trim()).also { inbox = api.outbox(it.first) } } }) { Text("Send code") }
            } else {
                TextButton(onClick = { attempt { onDone(api.verifyContact(v.first, code)) } }, enabled = code.length == 6) { Text("Verify") }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** Authenticator app (TOTP, RFC 6238): scan the secret, then prove it with a code. */
@Composable
private fun TotpDialog(api: AccountApi, enabled: Boolean, onDismiss: () -> Unit, onDone: (Account) -> Unit) {
    val scope = rememberCoroutineScope()
    var setup by remember { mutableStateOf<Pair<String, String>?>(null) }
    var code by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        if (!enabled) {
            try {
                setup = api.setUpTotp()
            } catch (e: LabError) {
                error = e.display
            }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (enabled) "Turn off authenticator" else "Set up authenticator") },
        text = {
            Stack {
                setup?.let { (secret, uri) ->
                    Note("Scan with Google Authenticator, 1Password, … or type the key in by hand.")
                    remember(uri) { qr(uri) }?.let {
                        Card { Image(it.asImageBitmap(), contentDescription = "QR code", modifier = Modifier.size(200.dp)) }
                    }
                    SelectionContainer { Text(secret) }
                }
                if (enabled) Note("Enter a current code to prove you still have the authenticator.")
                Field(code, { code = it.filter(Char::isDigit).take(6) }, "6-digit code from the app", KeyboardType.NumberPassword)
                ErrorText(error)
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    scope.launch {
                        try {
                            onDone(api.confirmTotp(code, disable = enabled))
                        } catch (e: LabError) {
                            error = e.display
                        }
                    }
                },
                enabled = code.length == 6,
            ) { Text(if (enabled) "Turn off" else "Turn on") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

private fun qr(text: String): Bitmap? = runCatching {
    val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 512, 512)
    Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.RGB_565).apply {
        for (x in 0 until matrix.width) for (y in 0 until matrix.height) setPixel(x, y, if (matrix[x, y]) Color.BLACK else Color.WHITE)
    }
}.getOrNull()
