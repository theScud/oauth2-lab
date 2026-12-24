// xcode: set sdk=iOS

import Foundation
import Observation

/// The root coordinator: owns the shared services and decides which part of the
/// app is on screen. Feature coordinators (AuthCoordinator) handle their own
/// navigation and report back through closures.
@MainActor
@Observable
final class AppCoordinator {
    enum Phase {
        case loading
        case failed(String)
        case signedOut(AuthCoordinator)
        case signedIn
    }

    private(set) var phase: Phase = .loading
    private(set) var services: [LabService] = []
    var currentService: LabService? {
        didSet { UserDefaults.standard.set(currentService?.id, forKey: "currentService") }
    }

    let log = NetworkLog()
    let http: HTTPClient
    let auth: AuthAPI
    let tokens: TokenManager
    let api: APIClient

    init() {
        let keychain = Keychain(service: "com.oauthlab.accounts")
        TokenManager.forgetLoginAfterReinstall(keychain) // before the key is loaded
        http = HTTPClient(log: log, dpop: DPoPKey.loadOrCreate(keychain))
        auth = AuthAPI(http: http)
        tokens = TokenManager(api: auth)
        api = APIClient(http: http, tokens: tokens)
        tokens.onSessionEnded = { [weak self] in self?.showSignedOut() }
    }

    func launch() async {
        phase = .loading
        do {
            services = try await auth.services()
        } catch {
            phase = .failed(error.localizedDescription)
            return
        }
        let saved = UserDefaults.standard.string(forKey: "currentService")
        currentService = services.first { $0.id == saved } ?? services.first
        // A refresh token in the Keychain means we're still signed in: no login screen.
        if tokens.hasSession { phase = .signedIn } else { showSignedOut() }
    }

    func signOut() async {
        await tokens.signOut() // ends with onSessionEnded -> showSignedOut()
    }

    private func showSignedOut() {
        let coordinator = AuthCoordinator(
            auth: auth,
            resource: { [weak self] in self?.currentService?.resource ?? "" },
            onSignedIn: { [weak self] tokens, resource in
                self?.tokens.startSession(with: tokens, resource: resource)
                self?.phase = .signedIn
            })
        phase = .signedOut(coordinator)
    }
}
