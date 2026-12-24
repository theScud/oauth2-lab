import Foundation
import Observation

/// The single sign-on session.
///
/// - ONE refresh token (in the Keychain) is the login. It survives app restarts.
/// - Access tokens are per resource (service), short-lived, and only in memory.
/// - Need a token for a service? Use the cached one, or ask for a new one: by
///   token exchange (RFC 8693) when switching service, or by refresh (RFC 8707).
/// - Refresh tokens rotate (single use), so two refreshes must never run at the
///   same time: the second would present a token the first just used up.
@MainActor
@Observable
final class TokenManager {
    struct AccessToken {
        let value: String
        let scope: String
        let expiresAt: Date
        var isFresh: Bool { expiresAt.timeIntervalSinceNow > 30 } // renew a little early
    }

    private(set) var accessTokens: [String: AccessToken] = [:] // resource -> token
    private(set) var refreshToken: String?
    private(set) var lastEvent = "" // what the last token operation did, for the UI

    /// Called when the session ends (sign-out, or the refresh token stopped working).
    var onSessionEnded: (() -> Void)?

    private let api: AuthAPI
    private let keychain = Keychain(service: "com.oauthlab.accounts")
    private var refreshInFlight: Task<Void, Error>?

    init(api: AuthAPI) {
        self.api = api
        refreshToken = keychain.get("refresh_token")
    }

    /// iOS keeps Keychain items when the app is deleted. A reinstall must not resurrect
    /// an old login or DPoP key, so forget both on the first launch of an install.
    /// Call this before the DPoP key is loaded.
    static func forgetLoginAfterReinstall(_ keychain: Keychain) {
        guard !UserDefaults.standard.bool(forKey: "launchedBefore") else { return }
        keychain.delete("refresh_token")
        keychain.delete("dpop_key")
        UserDefaults.standard.set(true, forKey: "launchedBefore")
    }

    var hasSession: Bool { refreshToken != nil }

    /// After sign-in or sign-up: keep the refresh token, cache the first access token.
    func startSession(with tokens: TokenResponse, resource: String) {
        store(tokens, for: resource)
        lastEvent = "Signed in. Refresh token saved to the Keychain."
    }

    /// A valid access token for `resource`, refreshing if needed.
    func token(for resource: String) async throws -> String {
        if let cached = accessTokens[resource], cached.isFresh { return cached.value }
        try await refresh(for: resource)
        guard let token = accessTokens[resource] else { throw LabError.signedOut }
        return token.value
    }

    /// Switching service: exchange a token we already hold for one for the new
    /// service. No login screen, no refresh token used up: that's the SSO.
    func switchTo(_ resource: String) async throws -> String {
        if let cached = accessTokens[resource], cached.isFresh {
            lastEvent = "Reused the cached token for this service."
            return cached.value
        }
        if let subject = accessTokens.values.first(where: \.isFresh) {
            let exchanged = try await api.exchange(subject.value, resource: resource)
            store(exchanged, for: resource)
            lastEvent = "Token exchange (RFC 8693): swapped a token for another service into one for this service."
            return exchanged.accessToken
        }
        // Nothing fresh to exchange: the refresh token can reach any service (RFC 8707).
        return try await token(for: resource)
    }

    /// Server said 401: drop the cached token so the next call gets a new one.
    func invalidate(_ resource: String) {
        accessTokens[resource] = nil
    }

    /// Debug: pretend every access token expired, to watch the refresh happen.
    func expireAccessTokens() {
        accessTokens.removeAll()
        lastEvent = "Dropped all access tokens. The next call will refresh."
    }

    func refresh(for resource: String) async throws {
        // Wait for a refresh that's already running, then use its result if it covers us.
        while let running = refreshInFlight {
            _ = try? await running.value
            if accessTokens[resource]?.isFresh == true { return }
        }
        let task = Task { try await performRefresh(for: resource) }
        refreshInFlight = task
        defer { refreshInFlight = nil }
        try await task.value
    }

    private func performRefresh(for resource: String) async throws {
        guard let refreshToken else { throw LabError.signedOut }
        do {
            let tokens = try await api.refresh(refreshToken, resource: resource)
            store(tokens, for: resource)
            lastEvent = "Refreshed (RFC 6749 §6 + RFC 8707 resource). The old refresh token is now dead: rotation."
        } catch let error as LabError where error.code == "invalid_grant" {
            // Revoked, expired, or the server restarted: the login is over.
            endSession()
            throw LabError.signedOut
        }
    }

    func signOut() async {
        if let refreshToken { try? await api.revoke(refreshToken) } // kills every service token of this login
        endSession()
    }

    private func store(_ tokens: TokenResponse, for resource: String) {
        accessTokens[resource] = AccessToken(
            value: tokens.accessToken,
            scope: tokens.scope ?? "",
            expiresAt: Date().addingTimeInterval(TimeInterval(tokens.expiresIn)))
        if let rotated = tokens.refreshToken {
            refreshToken = rotated
            keychain.set(rotated, for: "refresh_token")
        }
    }

    private func endSession() {
        keychain.delete("refresh_token")
        refreshToken = nil
        accessTokens.removeAll()
        onSessionEnded?()
    }
}
