package com.oauthlab.accounts

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.oauthlab.accounts.auth.ApiClient
import com.oauthlab.accounts.auth.DPoPKey
import com.oauthlab.accounts.auth.AuthApi
import com.oauthlab.accounts.auth.AuthCoordinator
import com.oauthlab.accounts.auth.TokenManager
import com.oauthlab.accounts.core.HttpClient
import com.oauthlab.accounts.core.LabError
import com.oauthlab.accounts.core.LabService
import com.oauthlab.accounts.core.NetworkLog
import com.oauthlab.accounts.core.SecureStore
import kotlinx.coroutines.launch

/**
 * The root coordinator: owns the shared services and decides which part of the
 * app is on screen. AuthCoordinator handles its own navigation and reports back.
 */
class AppCoordinator(application: Application) : AndroidViewModel(application) {
    sealed interface Phase {
        data object Loading : Phase
        data class Failed(val message: String) : Phase
        data class SignedOut(val auth: AuthCoordinator) : Phase
        data object SignedIn : Phase
    }

    var phase by mutableStateOf<Phase>(Phase.Loading)
        private set
    var services by mutableStateOf(emptyList<LabService>())
        private set
    var currentService by mutableStateOf<LabService?>(null)
        private set

    val log = NetworkLog()
    private val http = HttpClient(log, DPoPKey.loadOrCreate())
    val auth = AuthApi(http)
    val tokens = TokenManager(auth, SecureStore(application))
    val api = ApiClient(http, tokens)
    private val prefs = application.getSharedPreferences("settings", 0)

    init {
        tokens.onSessionEnded = { showSignedOut() }
        launch()
    }

    fun launch() = viewModelScope.launch {
        phase = Phase.Loading
        try {
            services = auth.services()
        } catch (e: LabError) {
            phase = Phase.Failed(e.display)
            return@launch
        }
        val saved = prefs.getString("currentService", null)
        currentService = services.firstOrNull { it.id == saved } ?: services.firstOrNull()
        // An encrypted refresh token on disk means we're still signed in: no login screen.
        if (tokens.hasSession) phase = Phase.SignedIn else showSignedOut()
    }

    fun select(service: LabService) {
        currentService = service
        prefs.edit().putString("currentService", service.id).apply()
    }

    fun signOut() = viewModelScope.launch { tokens.signOut() } // ends with onSessionEnded -> showSignedOut()

    private fun showSignedOut() {
        phase = Phase.SignedOut(
            AuthCoordinator(
                api = auth,
                resource = { currentService?.resource.orEmpty() },
                onSignedIn = { result, resource ->
                    tokens.startSession(result, resource)
                    phase = Phase.SignedIn
                },
            ),
        )
    }
}
