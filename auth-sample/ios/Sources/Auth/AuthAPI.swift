import Foundation

/// What /authorize-challenge and /register answer.
enum ChallengeResult {
    /// Done: redeem this at /token with the PKCE verifier.
    case authorizationCode(String)
    /// "insufficient_authorization": the AS wants another step.
    case needMore(ChallengeStep)
    case failed(LabError)
}

/// One "insufficient_authorization" response (draft-ietf-oauth-first-party-apps).
struct ChallengeStep {
    let authSession: String
    let message: String
    /// Choices for the next step, e.g. ["password", "email_otp"] or ["totp"].
    let methods: [String]
    /// Set when a code was just sent: "email_otp", "sms_otp" or "verify".
    let method: String?
    let sentTo: String?
    let codeLength: Int
}

/// Every call this app makes to the Authorization Server's OAuth endpoints.
@MainActor
struct AuthAPI {
    let http: HTTPClient
    private var server: URL { LabConfig.authServer }

    func services() async throws -> [LabService] {
        let response = try await http.send("GET", server.appending(path: "services"))
        struct Body: Decodable { let services: [LabService] }
        guard response.status == 200 else { throw LabError(status: response.status, json: response.json) }
        return try JSONDecoder.lab.decode(Body.self, from: response.data).services
    }

    // MARK: Sign in and sign up (no browser: first-party apps only)

    func startSignIn(identifier: String, pkce: PKCE, resource: String) async throws -> ChallengeResult {
        try await challenge("authorize-challenge", [
            ("client_id", LabConfig.clientID),
            ("scope", LabConfig.scope),
            ("code_challenge", pkce.challenge),
            ("code_challenge_method", "S256"),
            ("resource", resource), // which service the first access token is for
            ("identifier", identifier),
        ])
    }

    func register(name: String, identifier: String, password: String?, pkce: PKCE, resource: String) async throws -> ChallengeResult {
        var form = [
            ("client_id", LabConfig.clientID),
            ("scope", LabConfig.scope),
            ("code_challenge", pkce.challenge),
            ("code_challenge_method", "S256"),
            ("resource", resource),
            ("identifier", identifier),
            ("name", name),
        ]
        if let password, !password.isEmpty { form.append(("password", password)) }
        return try await challenge("register", form)
    }

    /// Any later round: ("method", "password"), ("password", …) and so on.
    func continueChallenge(authSession: String, _ form: [(String, String)]) async throws -> ChallengeResult {
        try await challenge("authorize-challenge", [("auth_session", authSession)] + form)
    }

    private func challenge(_ path: String, _ form: [(String, String)]) async throws -> ChallengeResult {
        let response = try await http.send("POST", server.appending(path: path), form: form)
        let json = response.json
        if response.status == 200, let code = json["authorization_code"] as? String { return .authorizationCode(code) }
        guard json["error"] as? String == "insufficient_authorization", let session = json["auth_session"] as? String else {
            return .failed(LabError(status: response.status, json: json))
        }
        return .needMore(ChallengeStep(
            authSession: session,
            message: json["error_description"] as? String ?? "",
            methods: json["methods"] as? [String] ?? [],
            method: json["method"] as? String,
            sentTo: json["sent_to"] as? String,
            codeLength: json["code_length"] as? Int ?? 6))
    }

    /// Lab only: the messages a real server would have emailed or texted.
    func outbox(ref: String) async throws -> [OutboxMessage] {
        var url = server.appending(path: "dev/outbox")
        url.append(queryItems: [URLQueryItem(name: "ref", value: ref)])
        struct Body: Decodable { let messages: [OutboxMessage] }
        return try JSONDecoder.lab.decode(Body.self, from: try await http.send("GET", url).data).messages
    }

    // MARK: Token endpoint

    func redeem(code: String, verifier: String) async throws -> TokenResponse {
        try await token([
            ("grant_type", "authorization_code"),
            ("client_id", LabConfig.clientID),
            ("code", code),
            ("code_verifier", verifier),
        ])
    }

    /// RFC 6749 §6 + RFC 8707: a fresh access token for `resource`, and a rotated refresh token.
    func refresh(_ refreshToken: String, resource: String) async throws -> TokenResponse {
        try await token([
            ("grant_type", "refresh_token"),
            ("client_id", LabConfig.clientID),
            ("refresh_token", refreshToken),
            ("resource", resource),
        ])
    }

    /// RFC 8693: swap a token for one service into a token for another. The SSO hop.
    func exchange(_ subjectToken: String, resource: String) async throws -> TokenResponse {
        try await token([
            ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
            ("client_id", LabConfig.clientID),
            ("subject_token", subjectToken),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
            ("resource", resource),
        ])
    }

    /// RFC 7009. Revoking the refresh token ends the whole login, on every service.
    func revoke(_ token: String) async throws {
        _ = try await http.send("POST", server.appending(path: "revoke"), form: [("client_id", LabConfig.clientID), ("token", token)])
    }

    /// Every token request carries a DPoP proof, so the tokens come back bound to the app's key.
    private func token(_ form: [(String, String)]) async throws -> TokenResponse {
        let response = try await http.send("POST", server.appending(path: "token"), form: form, useDPoP: true)
        guard response.status == 200 else { throw LabError(status: response.status, json: response.json) }
        return try JSONDecoder.lab.decode(TokenResponse.self, from: response.data)
    }
}
