package com.oauthlab.accounts.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.unit.dp
import com.oauthlab.accounts.AppCoordinator
import com.oauthlab.accounts.core.LabError
import com.oauthlab.accounts.core.LabService
import com.oauthlab.accounts.core.Profile
import kotlinx.coroutines.launch

/** One service's profile and notes. Switching service swaps the token (RFC 8693), not the login. */
@Composable
fun HomeScreen(app: AppCoordinator) = Screen {
    val scope = rememberCoroutineScope()
    val service = app.currentService ?: return@Screen
    var profile by remember(service) { mutableStateOf<Profile?>(null) }
    var notes by remember(service) { mutableStateOf(emptyList<String>()) }
    var error by remember(service) { mutableStateOf<String?>(null) }
    var newNote by remember { mutableStateOf("") }
    var editing by remember { mutableStateOf(false) }

    suspend fun guarded(block: suspend () -> Unit) {
        try {
            block()
            error = null
        } catch (e: LabError) {
            error = e.display
        }
    }

    LaunchedEffect(service) {
        guarded {
            app.tokens.switchTo(service.resource) // SSO: exchange, no sign-in
            profile = Profile.from(app.api.call("GET", service.profileUrl, service.resource))
            notes = notesOf(app.api.call("GET", service.notesUrl, service.resource))
        }
    }

    Title(service.name)
    Row(Modifier.horizontalScroll(rememberScrollState())) {
        app.services.forEach { s: LabService ->
            FilterChip(selected = s == service, onClick = { app.select(s) }, label = { Text(s.name) })
            Spacer(Modifier.width(8.dp))
        }
    }
    Note(app.tokens.lastEvent)
    ErrorText(error)

    profile?.let { p ->
        Card(Modifier.fillMaxWidth()) {
            Stack {
                Text("Your profile here")
                Title(p.displayName)
                if (p.bio.isNotEmpty()) Text(p.bio)
                Note("Account ${p.sub}. Same account in every service, a separate profile in each.")
                TextButton(onClick = { editing = true }) { Text("Edit profile") }
            }
        }
    }

    Text("Notes")
    notes.forEach { Text("• $it") }
    if (notes.isEmpty()) Note("No notes in ${service.name} yet.")
    HorizontalDivider()
    Field(newNote, { newNote = it }, "New note")
    Button(
        onClick = {
            scope.launch {
                guarded {
                    notes = notesOf(app.api.call("POST", service.notesUrl, service.resource, listOf("text" to newNote)))
                    newNote = ""
                }
            }
        },
        enabled = newNote.isNotBlank(),
    ) { Text("Add note") }

    if (editing) {
        profile?.let { p ->
            EditProfileDialog(p, onDismiss = { editing = false }) { name, bio ->
                scope.launch {
                    guarded {
                        profile = Profile.from(
                            app.api.call("PATCH", service.profileUrl, service.resource, listOf("display_name" to name, "bio" to bio)),
                        )
                        editing = false
                    }
                }
            }
        }
    }
}

private fun notesOf(json: org.json.JSONObject): List<String> {
    val list = json.optJSONArray("notes") ?: return emptyList()
    return (0 until list.length()).map { list.getString(it) }
}

@Composable
private fun EditProfileDialog(profile: Profile, onDismiss: () -> Unit, onSave: (String, String) -> Unit) {
    var name by remember { mutableStateOf(profile.displayName) }
    var bio by remember { mutableStateOf(profile.bio) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Profile in ${profile.serviceName}") },
        text = {
            Stack {
                Field(name, { name = it }, "Display name")
                Field(bio, { bio = it }, "Bio")
                Note("Only this service sees this profile.")
            }
        },
        confirmButton = { TextButton(onClick = { onSave(name, bio) }, enabled = name.isNotBlank()) { Text("Save") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
