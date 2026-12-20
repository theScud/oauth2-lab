import AuthenticationServices
import Foundation
import Observation
import SwiftUI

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

/// Screen 1: the Authorization Code + PKCE flow for a public client, with
/// bearer tokens. Same step numbering as the web app's Flow log.
@MainActor
@Observable
final class PKCEFlow {
    let log = FlowLog()
    private(set) var accessToken: String?
    private(set) var grantedScope: String?
    private(set) var isBusy = false
    var attackMode: AttackMode = .normal

    // Kept only for the "Replay last code" experiment.
    private var lastCode: String?
    private var lastVerifier: String?
    var canReplay: Bool { lastCode != nil }

    func logIn(with session: WebAuthenticationSession) async {
        isBusy = true
        defer { isBusy = false }

        guard let result = await runAuthorizationRequest(session: session, log: log) else { return }
        lastCode = result.code
        lastVerifier = result.verifier

        // ── Step 4: redeem the code ─────────────────────────────────────────
        switch attackMode {
        case .normal:
            await redeem(code: result.code, verifier: result.verifier,
                         title: "Step 4 · Exchange code + code_verifier for tokens (no client secret!)")

        case .wrongVerifier:
            await redeem(code: result.code, verifier: PKCE.makeVerifier(),
                         title: "Step 4 · 🧪 Exchange the code with a WRONG code_verifier")

        case .stolenCode:
            log.add("😈 A malicious app intercepted the redirect", """
            On a real phone, another app could register the same URL scheme and receive
            \(LabConfig.redirectURI)?code=…

            The attacker now has:
              ✔ the code
              ✔ the code_challenge (it was in the URL)
              ✘ the code_verifier — it never left this app
            The attacker also needs no client secret, because this client has none.
            """, .attack)
            await redeem(code: result.code, verifier: PKCE.makeVerifier(),
                         title: "😈 Attacker redeems the stolen code with its own verifier", isAttacker: true)
            log.add("😈 Result", """
            The attacker got no tokens. PKCE stopped it.
            The AS also burned the code on that failed attempt, so the real app's
            exchange below fails too. Worst case for you: log in again.
            Without PKCE, the attacker would now hold your access token.
            """, .attack)
            await redeem(code: result.code, verifier: result.verifier,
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
        log.add("Step 6 · GET \(request.url!.absoluteString)",
                accessToken.map { "Authorization: Bearer \($0)" } ?? "(no access token)")

        guard let response = await log.send(request) else { return }
        log.add("API responded \(response.status)", LabHTTP.describe(response),
                response.status == 200 ? .success : .failure)
    }

    private func redeem(code: String, verifier: String, title: String, isAttacker: Bool = false) async {
        let form = tokenRequestForm(code: code, verifier: verifier)
        log.add(title, """
        POST \(LabConfig.tokenEndpoint.absoluteString)
        Content-Type: application/x-www-form-urlencoded
        (no Authorization header: a public client has no secret)

        \(LabHTTP.describe(form))
        """, isAttacker ? .attack : .info)

        var request = URLRequest(url: LabConfig.tokenEndpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = LabHTTP.formBody(form)

        guard let response = await log.send(request) else { return }
        if response.status == 200, !isAttacker, let token = response.json["access_token"] as? String {
            accessToken = token
            grantedScope = response.json["scope"] as? String
            log.add("Step 5 · Token endpoint responded 200 ✅", LabHTTP.prettyJSON(response.json), .success)
        } else {
            log.add("Token endpoint responded \(response.status)", LabHTTP.prettyJSON(response.json),
                    isAttacker && response.status == 200 ? .attack : .failure)
        }
    }
}
