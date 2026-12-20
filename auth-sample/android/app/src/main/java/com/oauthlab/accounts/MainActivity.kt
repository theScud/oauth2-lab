package com.oauthlab.accounts

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import com.oauthlab.accounts.ui.AccountScreen
import com.oauthlab.accounts.ui.DebugScreen
import com.oauthlab.accounts.ui.ErrorText
import com.oauthlab.accounts.ui.HomeScreen
import com.oauthlab.accounts.ui.Screen
import com.oauthlab.accounts.ui.SignedOutFlow

class MainActivity : ComponentActivity() {
    private val app: AppCoordinator by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { MaterialTheme { Root(app) } }
    }
}

@Composable
private fun Root(app: AppCoordinator) {
    when (val phase = app.phase) {
        AppCoordinator.Phase.Loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator()
        }
        is AppCoordinator.Phase.Failed -> Scaffold { padding ->
            Screen(Modifier.padding(padding)) {
                ErrorText(phase.message)
                Button(onClick = { app.launch() }) { Text("Try again") }
            }
        }
        is AppCoordinator.Phase.SignedOut -> Scaffold { padding ->
            Box(Modifier.padding(padding)) { SignedOutFlow(app, phase.auth) }
        }
        AppCoordinator.Phase.SignedIn -> SignedIn(app)
    }
}

@Composable
private fun SignedIn(app: AppCoordinator) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val tabs = listOf("Notes", "Account", "Tokens")
    Scaffold(
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { i, title ->
                    NavigationBarItem(selected = tab == i, onClick = { tab = i }, icon = {}, label = { Text(title) })
                }
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding)) {
            when (tab) {
                0 -> HomeScreen(app)
                1 -> AccountScreen(app)
                else -> DebugScreen(app)
            }
        }
    }
}
