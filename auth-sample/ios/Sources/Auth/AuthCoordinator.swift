import Foundation
import Observation

/// Sign-in and sign-up, as a NavigationStack path. Each step is one round of
/// /authorize-challenge or /register; the server decides what comes next, and
/// this coordinator turns its answer into the next screen.
@MainActor
@Observable
final class AuthCoordinator {
    enum Route: Hashable {
        case identifier
        case methods
        case password
        case code(CodeKind)
        case register
    }

    enum CodeKind: Hashable {
        case email, sms, totp, verify

        /// The `method` value the AS expects for this code.
        var method: String {
            switch self {
            case .email: "email_otp"
            case .sms: "sms_otp"
            case .totp: "totp"
            case .verify: "verify"
            }
        }
    }

    var path: [Route] = []
    var identifier = ""
    private(set) var methods: [String] = []
    private(set) var step: ChallengeStep?
    var error: String?
    private(set) var isWorking = false

    private let auth: AuthAPI
    private let resource: () -> String
    private let onSignedIn: (TokenResponse, String) -> Void
    private var authSession: String?
    private var pkce = PKCE()
    private var attemptResource = ""

    init(auth: AuthAPI, resource: @escaping () -> String, onSignedIn: @escaping (TokenResponse, String) -> Void) {
        self.auth = auth
        self.resource = resource
        self.onSignedIn = onSignedIn
    }

    // MARK: Entry points

    func showSignIn() {
        reset()
        path = [.identifier]
    }

    func showRegister() {
        reset()
        path = [.register]
    }

    // MARK: Sign in

    func submitIdentifier() async {
        await run(codeKind: nil) {
            self.beginAttempt()
            return try await self.auth.startSignIn(identifier: self.identifier, pkce: self.pkce, resource: self.attemptResource)
        }
    }

    func choose(_ method: String) async {
        if method == "password" {
            error = nil
            path.append(.password)
            return
        }
        // email_otp / sms_otp: the first call (no code) makes the server send one.
        await send([("method", method)], codeKind: method == "email_otp" ? .email : .sms)
    }

    func submitPassword(_ password: String) async {
        await send([("method", "password"), ("password", password)], codeKind: nil)
    }

    func submitCode(_ code: String, kind: CodeKind) async {
        await send([("method", kind.method), ("code", code)], codeKind: nil)
    }

    func resendCode(kind: CodeKind) async {
        await send([("method", kind == .verify ? "resend" : kind.method)], codeKind: kind)
    }

    // MARK: Sign up

    func register(name: String, identifier: String, password: String) async {
        self.identifier = identifier
        await run(codeKind: .verify) {
            self.beginAttempt()
            return try await self.auth.register(
                name: name, identifier: identifier, password: password, pkce: self.pkce, resource: self.attemptResource)
        }
    }

    /// Lab only: read what would have been emailed or texted for this attempt.
    func outbox() async -> [OutboxMessage] {
        guard let authSession else { return [] }
        return (try? await auth.outbox(ref: authSession)) ?? []
    }

    // MARK: Plumbing

    private func beginAttempt() {
        pkce = PKCE() // fresh verifier for every attempt
        attemptResource = resource()
        authSession = nil
    }

    private func send(_ form: [(String, String)], codeKind: CodeKind?) async {
        guard let authSession else { return restart("Start again.") }
        await run(codeKind: codeKind) { try await self.auth.continueChallenge(authSession: authSession, form) }
    }

    private func run(codeKind: CodeKind?, _ call: @escaping () async throws -> ChallengeResult) async {
        isWorking = true
        error = nil
        defer { isWorking = false }
        do {
            try await handle(try await call(), codeKind: codeKind)
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// The server's answer decides the next screen.
    private func handle(_ result: ChallengeResult, codeKind: CodeKind?) async throws {
        switch result {
        case let .authorizationCode(code):
            // Same token request as a browser login, minus redirect_uri.
            let tokens = try await auth.redeem(code: code, verifier: pkce.verifier)
            onSignedIn(tokens, attemptResource)

        case let .needMore(step):
            authSession = step.authSession
            self.step = step
            if step.methods == ["totp"] {
                show(.code(.totp)) // first factor ok; the account has an authenticator app
            } else if let codeKind, step.method != nil {
                show(.code(codeKind)) // a code was just sent
            } else {
                methods = step.methods
                show(.methods)
            }

        case let .failed(error):
            if error.code == "invalid_session" {
                restart(error.message)
            } else {
                self.error = error.errorDescription
            }
        }
    }

    private func show(_ route: Route) {
        if path.last != route { path.append(route) }
    }

    private func restart(_ message: String) {
        let first = path.first ?? .identifier
        reset()
        path = [first]
        error = message
    }

    private func reset() {
        authSession = nil
        step = nil
        methods = []
        error = nil
    }
}
