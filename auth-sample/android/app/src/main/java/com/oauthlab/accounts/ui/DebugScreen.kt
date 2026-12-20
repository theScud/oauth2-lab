package com.oauthlab.accounts.ui

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Card
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import com.oauthlab.accounts.AppCoordinator
import com.oauthlab.accounts.core.LabError
import kotlinx.coroutines.launch

/** What the app holds, and every request it made. */
@Composable
fun DebugScreen(app: AppCoordinator) = Screen {
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf<String?>(null) }
    val tokens = app.tokens

    Title("Tokens")
    Text("Refresh token (encrypted on disk)")
    Note(tokens.refreshToken?.let { it.take(12) + "…" } ?: "none")
    Text("Access tokens (memory only), one per resource")
    tokens.accessTokens.forEach { (resource, token) ->
        val seconds = (token.expiresAt - System.currentTimeMillis()) / 1000
        Note("$resource\n  ${token.value.take(12)}…  scope: ${token.scope}  expires in ${seconds}s")
    }
    Row {
        OutlinedButton(onClick = { tokens.expireAccessTokens() }) { Text("Expire access tokens") }
        OutlinedButton(onClick = {
            val resource = app.currentService?.resource ?: return@OutlinedButton
            scope.launch {
                message = try {
                    tokens.refresh(resource, force = true)
                    "Refreshed."
                } catch (e: LabError) {
                    e.display
                }
            }
        }) { Text("Refresh now") }
    }
    message?.let { Note(it) }
    Note(tokens.lastEvent)

    Text("Requests")
    app.log.entries.forEach { entry ->
        Card(Modifier.fillMaxWidth()) {
            Stack {
                Text(entry.request, fontFamily = FontFamily.Monospace)
                Text("→ ${entry.status}", fontFamily = FontFamily.Monospace)
                Note(entry.response.take(1500))
            }
        }
    }
}
