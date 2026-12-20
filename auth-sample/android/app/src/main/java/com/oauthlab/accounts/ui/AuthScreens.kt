package com.oauthlab.accounts.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.oauthlab.accounts.AppCoordinator
import com.oauthlab.accounts.auth.AuthCoordinator
import com.oauthlab.accounts.auth.AuthCoordinator.CodeKind
import com.oauthlab.accounts.auth.AuthCoordinator.Route
import com.oauthlab.accounts.core.OutboxMessage
import kotlinx.coroutines.launch

/** Signed out: the welcome screen, then whatever route the AuthCoordinator is on. */
@Composable
fun SignedOutFlow(app: AppCoordinator, auth: AuthCoordinator) {
    val route = auth.backStack.lastOrNull()
    BackHandler(enabled = route != null) { auth.back() }
    when (route) {
        null -> Welcome(app, auth)
        Route.Identifier -> IdentifierScreen(auth)
        Route.Methods -> MethodsScreen(auth)
        Route.Password -> PasswordScreen(auth)
        is Route.Code -> CodeScreen(auth, route.kind)
        Route.Register -> RegisterScreen(auth)
    }
}

@Composable
private fun Welcome(app: AppCoordinator, auth: AuthCoordinator) = Screen {
    Title("Lab Accounts")
    Note("One account and one sign-in for every service. Each keeps its own profile and notes.")
    Text("Start in")
    Row(Modifier.horizontalScroll(rememberScrollState())) {
        app.services.forEach { service ->
            FilterChip(
                selected = service == app.currentService,
                onClick = { app.select(service) },
                label = { Text(service.name) },
            )
            Spacer(Modifier.width(8.dp))
        }
    }
    Note("The first access token is for this service (RFC 8707 resource). Other services come later by token exchange, no new sign-in.")
    Button(onClick = auth::showSignIn, modifier = Modifier.fillMaxWidth()) { Text("Sign in") }
    OutlinedButton(onClick = auth::showRegister, modifier = Modifier.fillMaxWidth()) { Text("Create account") }
}

@Composable
private fun IdentifierScreen(auth: AuthCoordinator) = Screen {
    val scope = rememberCoroutineScope()
    Title("Sign in")
    Field(auth.identifier, { auth.identifier = it }, "Email or phone (+15550100001)", KeyboardType.Email)
    ErrorText(auth.error)
    Button(
        onClick = { scope.launch { auth.submitIdentifier() } },
        enabled = !auth.isWorking && auth.identifier.isNotBlank(),
        modifier = Modifier.fillMaxWidth(),
    ) { Text(if (auth.isWorking) "…" else "Continue") }
    Note("Demo accounts: alice@example.com or +15550100001 (password wonderland), bob@example.com (password builder).")
}

@Composable
private fun MethodsScreen(auth: AuthCoordinator) = Screen {
    val scope = rememberCoroutineScope()
    Title("How do you want to sign in?")
    Note(auth.identifier)
    auth.methods.filter { it != "passkey" }.forEach { method ->
        OutlinedButton(
            onClick = { scope.launch { auth.choose(method) } },
            enabled = !auth.isWorking,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(methodTitle(method)) }
    }
    ErrorText(auth.error)
    Note("The server offers what this account supports. For an unknown account it offers the same choices, so this screen doesn't reveal who has an account.")
}

private fun methodTitle(method: String) = when (method) {
    "password" -> "Password"
    "email_otp" -> "Email me a code"
    "sms_otp" -> "Text me a code"
    "totp" -> "Authenticator app"
    else -> method
}

@Composable
private fun PasswordScreen(auth: AuthCoordinator) = Screen {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    Title("Password")
    Note(auth.identifier)
    Field(password, { password = it }, "Password", KeyboardType.Password, secret = true)
    ErrorText(auth.error)
    Button(
        onClick = { scope.launch { auth.submitPassword(password) } },
        enabled = !auth.isWorking && password.isNotEmpty(),
        modifier = Modifier.fillMaxWidth(),
    ) { Text("Sign in") }
}

@Composable
private fun CodeScreen(auth: AuthCoordinator, kind: CodeKind) = Screen {
    val scope = rememberCoroutineScope()
    var code by remember(kind) { mutableStateOf("") }
    var inbox by remember(kind) { mutableStateOf(emptyList<OutboxMessage>()) }
    val step = auth.step
    Title(codeTitle(kind))
    step?.message?.takeIf { it.isNotEmpty() }?.let { Note(it) }
    Field(code, { code = it.filter(Char::isDigit).take(6) }, "6-digit code", KeyboardType.NumberPassword)
    ErrorText(auth.error)
    Button(
        onClick = { scope.launch { auth.submitCode(code, kind) } },
        enabled = !auth.isWorking && code.length == 6,
        modifier = Modifier.fillMaxWidth(),
    ) { Text(if (kind == CodeKind.VERIFY) "Verify" else "Continue") }
    if (kind != CodeKind.TOTP) {
        TextButton(onClick = { scope.launch { auth.resendCode(kind) } }, enabled = !auth.isWorking) { Text("Send a new code") }
        DevInbox(inbox, onUse = { code = it }, onRefresh = { scope.launch { inbox = auth.outbox() } })
        LaunchedEffect(step?.authSession, step?.sentTo) { inbox = auth.outbox() }
    } else {
        Note("Open your authenticator app (Google Authenticator, 1Password, …) and enter the code for Lab Accounts.")
    }
}

private fun codeTitle(kind: CodeKind) = when (kind) {
    CodeKind.EMAIL -> "Check your email"
    CodeKind.SMS -> "Check your texts"
    CodeKind.TOTP -> "Authenticator code"
    CodeKind.VERIFY -> "Verify it's you"
}

/** Lab only: the codes a real server would have emailed or texted. */
@Composable
fun DevInbox(messages: List<OutboxMessage>, onUse: (String) -> Unit, onRefresh: () -> Unit) = Card(Modifier.fillMaxWidth()) {
    Stack {
        Text("Dev inbox")
        Note("The lab doesn't really send emails or texts: it files them under this sign-in's session id, readable only with that id.")
        messages.forEach { message ->
            Note("${message.channel.uppercase()} to ${message.to ?: "nobody"}")
            Text(message.text)
            message.code?.let { c -> TextButton(onClick = { onUse(c) }) { Text("Use $c") } }
        }
        TextButton(onClick = onRefresh) { Text("Refresh") }
    }
}

@Composable
private fun RegisterScreen(auth: AuthCoordinator) = Screen {
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf("") }
    var usePhone by remember { mutableStateOf(false) }
    var identifier by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    Title("Create account")
    Field(name, { name = it }, "Name")
    Row {
        FilterChip(selected = !usePhone, onClick = { usePhone = false }, label = { Text("Email") })
        Spacer(Modifier.width(8.dp))
        FilterChip(selected = usePhone, onClick = { usePhone = true }, label = { Text("Phone") })
    }
    Field(
        identifier,
        { identifier = it },
        if (usePhone) "Phone, e.g. +15550123456" else "Email",
        if (usePhone) KeyboardType.Phone else KeyboardType.Email,
    )
    Note("We'll send a code to prove it's yours. The account only exists once you enter it.")
    Field(password, { password = it }, "Password (optional, 8+ characters)", KeyboardType.Password, secret = true)
    Note("Leave it empty for a passwordless account: you'll sign in with codes.")
    ErrorText(auth.error)
    Button(
        onClick = { scope.launch { auth.register(name, identifier, password) } },
        enabled = !auth.isWorking && name.isNotBlank() && identifier.isNotBlank(),
        modifier = Modifier.fillMaxWidth(),
    ) { Text("Send code") }
}
