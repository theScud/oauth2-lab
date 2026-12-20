import AuthenticationServices
import Foundation
import Observation
import SwiftUI

struct LogEntry: Identifiable {
    enum Kind { case info, success, failure, attack }

    let id = UUID()
    let title: String
    let detail: String
    let kind: Kind
}

enum AttackMode: String, CaseIterable, Identifiable {
    case normal = "Normal"
    case stolenCode = "Stolen code"
    case wrongVerifier = "Wrong verifier"

    var id: Self { self }

    var explanation: String {
        switch self {
        case .normal: "A normal PKCE login."
        case .stolenCode: "A malicious app intercepts the redirect and tries to redeem the code first."
        case .wrongVerifier: "The app sends a code_verifier that doesn't match the code_challenge."
        }
    }
}

/// The Authorization Code + PKCE flow for a public client, step by step,
/// recording every step in `log` (same numbering as the web app's Flow log).
@MainActor
@Observable
final class OAuthFlow {
    private(set) var log: [LogEntry] = []
    private(set) var accessToken: String?
    private(set) var grantedScope: String?
    private(set) var isBusy = false
    var attackMode: AttackMode = .normal

    // Kept only for the "Replay last code" experiment.
    private var lastCode: String?
    private var lastVerifier: String?
    var canReplay: Bool { lastCode != nil }

    // MARK: - The flow

    func logIn(with session: WebAuthenticationSession) async {
        isBusy = true
        defer { isBusy = false }

        // ── Step 1: build the authorization request ─────────────────────────
        let state = PKCE.randomBase64URL(byteCount: 16)
        let verifier = PKCE.makeVerifier() // real picture: stays in memory
        let challenge = PKCE.challenge(for: verifier) // blurry picture: goes in the URL

        var components = URLComponents(url: LabConfig.authorizationEndpoint, resolvingAgainstBaseURL: false)!
        components.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: LabConfig.clientID),
            URLQueryItem(name: "redirect_uri", value: LabConfig.redirectURI),
            URLQueryItem(name: "scope", value: LabConfig.scope),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        let authorizationURL = components.url!

        add("Step 1 · Open the authorization endpoint in a secure browser sheet", """
        Generated on this device, kept in memory:
          state          = \(state)
          code_verifier  = \(verifier)
                           ↑ the real picture. NOT sent now.

        code_challenge = BASE64URL(SHA256(code_verifier))
                       = \(challenge)
                         ↑ the blurry picture. Sent in the URL below.

        \(pretty(authorizationURL))
        """)

        // ── Step 2: user signs in at the AS, inside ASWebAuthenticationSession ─
        // The sheet is a real Safari context the app cannot read or inject into,
        // so the password stays between the user and the AS.
        let callbackURL: URL
        do {
            callbackURL = try await session.authenticate(
                using: authorizationURL,
                callback: .customScheme(LabConfig.callbackScheme),
                preferredBrowserSession: .ephemeral, // no shared cookies, no "wants to sign in" prompt
                additionalHeaderFields: [:]
            )
        } catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {
            add("Login cancelled", "The sheet was closed before finishing.", .failure)
            return
        } catch {
            add("Could not complete the login sheet", error.localizedDescription, .failure)
            return
        }
        add("Step 2 · (inside the browser sheet — this app never saw it)",
            "You typed your password into the authorization server's page.\nThe app can't read that sheet.")

        // ── Step 3: the AS redirected to our custom scheme ──────────────────
        let params = queryItems(of: callbackURL)
        add("Step 3 · Sheet closed with the callback URL", pretty(callbackURL))

        guard params["state"] == state else {
            add("⛔ REJECTED: state mismatch", "expected \(state)\nreceived \(params["state"] ?? "(none)")", .failure)
            return
        }
        if let error = params["error"] {
            add("Authorization failed: \(error)", params["error_description"] ?? "", .failure)
            return
        }
        guard let code = params["code"] else {
            add("No code in the callback", "", .failure)
            return
        }
        lastCode = code
        lastVerifier = verifier

        // ── Step 4: redeem the code ─────────────────────────────────────────
        switch attackMode {
        case .normal:
            await redeem(code: code, verifier: verifier,
                         title: "Step 4 · Exchange code + code_verifier for tokens (no client secret!)")

        case .wrongVerifier:
            await redeem(code: code, verifier: PKCE.makeVerifier(),
                         title: "Step 4 · 🧪 Exchange the code with a WRONG code_verifier")

        case .stolenCode:
            add("😈 A malicious app intercepted the redirect", """
            On a real phone, another app could register the same URL scheme and receive
            \(LabConfig.redirectURI)?code=…

            The attacker now has:
              ✔ the code
              ✔ the code_challenge (it was in the URL)
              ✘ the code_verifier — it never left this app
            The attacker also needs no client secret, because this client has none.
            """, .attack)
            await redeem(code: code, verifier: PKCE.makeVerifier(),
                         title: "😈 Attacker redeems the stolen code with its own verifier", isAttacker: true)
            add("😈 Result", """
            The attacker got no tokens. PKCE stopped it.
            The AS also burned the code on that failed attempt, so the real app's
            exchange below fails too. Worst case for you: log in again.
            Without PKCE, the attacker would now hold your access token.
            """, .attack)
            await redeem(code: code, verifier: verifier,
                         title: "Step 4 · Real app redeems with the right verifier (too late)")
        }
    }

    func replayLastCode() async {
        guard let lastCode, let lastVerifier else { return }
        isBusy = true
        defer { isBusy = false }
        await redeem(code: lastCode, verifier: lastVerifier,
                     title: "🧪 Replay: the SAME code again, with the RIGHT verifier")
    }

    func callAPI(_ path: String) async {
        isBusy = true
        defer { isBusy = false }

        var request = URLRequest(url: LabConfig.apiBaseURL.appending(path: path))
        if let accessToken {
            request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        }
        add("Step 6 · GET \(request.url!.absoluteString)",
            accessToken.map { "Authorization: Bearer \($0)" } ?? "(no access token)")

        guard let response = await send(request) else { return }
        let header = response.wwwAuthenticate.map { "WWW-Authenticate: \($0)\n\n" } ?? ""
        add("API responded \(response.status)", header + prettyJSON(response.json),
            response.status == 200 ? .success : .failure)
    }

    func clear() {
        log.removeAll()
        accessToken = nil
        grantedScope = nil
        lastCode = nil
        lastVerifier = nil
    }

    // MARK: - Token request

    /// POST /token as a public client: client_id identifies us, code_verifier
    /// proves we started this flow. No Authorization header, no secret.
    private func redeem(code: String, verifier: String, title: String, isAttacker: Bool = false) async {
        let form: [(String, String)] = [
            ("grant_type", "authorization_code"),
            ("client_id", LabConfig.clientID),
            ("code", code),
            ("redirect_uri", LabConfig.redirectURI),
            ("code_verifier", verifier),
        ]
        add(title, """
        POST \(LabConfig.tokenEndpoint.absoluteString)
        Content-Type: application/x-www-form-urlencoded
        (no Authorization header: a public client has no secret)

        \(form.map { "  \($0.0.padded()) = \($0.1)" }.joined(separator: "\n"))
        """, isAttacker ? .attack : .info)

        var request = URLRequest(url: LabConfig.tokenEndpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(formEncode(form).utf8)

        guard let response = await send(request) else { return }
        if response.status == 200, !isAttacker, let token = response.json["access_token"] as? String {
            accessToken = token
            grantedScope = response.json["scope"] as? String
            add("Step 5 · Token endpoint responded 200 ✅", prettyJSON(response.json), .success)
        } else {
            add("Token endpoint responded \(response.status)", prettyJSON(response.json),
                isAttacker && response.status == 200 ? .attack : .failure)
        }
    }

    // MARK: - Helpers

    private struct Response {
        let status: Int
        let json: [String: Any]
        let wwwAuthenticate: String?
    }

    private func send(_ request: URLRequest) async -> Response? {
        do {
            let (data, urlResponse) = try await URLSession.shared.data(for: request)
            guard let http = urlResponse as? HTTPURLResponse else { return nil }
            let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
            return Response(status: http.statusCode, json: json,
                            wwwAuthenticate: http.value(forHTTPHeaderField: "WWW-Authenticate"))
        } catch {
            add("Network error", """
            \(error.localizedDescription)

            Is the lab running? In the oauth2-lab folder: npm start
            """, .failure)
            return nil
        }
    }

    private func add(_ title: String, _ detail: String = "", _ kind: LogEntry.Kind = .info) {
        log.append(LogEntry(title: title, detail: detail, kind: kind))
    }

    private func queryItems(of url: URL) -> [String: String] {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        return Dictionary(items.map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
    }

    private func pretty(_ url: URL) -> String {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return url.absoluteString }
        var base = components
        base.query = nil
        let lines = (components.queryItems ?? []).map { "  \($0.name.padded()) = \($0.value ?? "")" }
        return ([base.string ?? url.absoluteString] + lines).joined(separator: "\n")
    }

    private func prettyJSON(_ json: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: json,
                                                     options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        else { return "\(json)" }
        return String(decoding: data, as: UTF8.self)
    }

    private func formEncode(_ pairs: [(String, String)]) -> String {
        // RFC 3986 unreserved characters only; everything else is percent-encoded.
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        func encode(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: unreserved) ?? s }
        return pairs.map { "\(encode($0.0))=\(encode($0.1))" }.joined(separator: "&")
    }
}

private extension String {
    func padded(_ width: Int = 22) -> String {
        padding(toLength: max(width, count), withPad: " ", startingAt: 0)
    }
}
