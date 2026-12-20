import AuthenticationServices
import Foundation
import Observation
import SwiftUI

/// Screen 2: the same login, but the token is bound to a key pair that only
/// this app holds (DPoP, RFC 9449). Every request then carries a fresh proof
/// signed with that key, so a stolen access token is useless on its own.
@MainActor
@Observable
final class DPoPFlow {
    let log = FlowLog()
    private(set) var key = DPoPKey()
    private(set) var accessToken: String?
    private(set) var tokenType: String?
    private(set) var boundJkt: String? // the key the token was bound to at login
    private(set) var isBusy = false

    // Kept only for the "Replay last proof" experiment.
    private var lastProof: (jwt: String, path: String)?
    var canReplay: Bool { lastProof != nil && accessToken != nil }

    // MARK: - Login

    func logIn(with session: WebAuthenticationSession) async {
        await busy {
            guard let result = await runAuthorizationRequest(session: session, log: log) else { return }

            // ── Step 4: token request, with a proof of possession ───────────
            let proof = key.proof(method: "POST", url: LabConfig.tokenEndpoint)
            log.add("Step 4a · Sign a DPoP proof for the token request", proof.explained + """


            No "ath" claim yet: there is no access token to point at.
            """)

            let form = tokenRequestForm(code: result.code, verifier: result.verifier)
            var request = URLRequest(url: LabConfig.tokenEndpoint)
            request.httpMethod = "POST"
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            request.setValue(proof.jwt, forHTTPHeaderField: "DPoP")
            request.httpBody = LabHTTP.formBody(form)
            log.add("Step 4b · Exchange the code, with the proof in a DPoP header", """
            POST \(LabConfig.tokenEndpoint.absoluteString)
            DPoP: \(proof.jwt.prefix(40))…

            \(LabHTTP.describe(form))
            """)

            guard let response = await log.send(request) else { return }
            guard response.status == 200, let token = response.json["access_token"] as? String else {
                log.add("Token endpoint responded \(response.status)", LabHTTP.prettyJSON(response.json), .failure)
                return
            }
            accessToken = token
            tokenType = response.json["token_type"] as? String
            boundJkt = key.thumbprint
            log.add("Step 5 · Token endpoint responded 200 ✅", LabHTTP.prettyJSON(response.json) + """


            token_type is "\(tokenType ?? "?")", not "Bearer". The AS bound this token to
            this app's key:
              jkt = SHA256(public key) = \(key.thumbprint)
            A copy of the token is useless without the private key.
            """, .success)
        }
    }

    // MARK: - API calls

    /// The proper way: a fresh proof, signed by our key, for this exact request.
    func callAPI(_ path: String) async {
        await busy {
            guard let accessToken else { return }
            let proof = key.proof(method: "GET", url: url(path), accessToken: accessToken)
            lastProof = (proof.jwt, path)
            log.add("Step 6a · Sign a fresh proof for GET /\(path)", proof.explained + """


            ath = BASE64URL(SHA256(access_token)) ties this proof to this token.
            """)
            await get(path, scheme: "DPoP", token: accessToken, proof: proof.jwt,
                      title: "Step 6b · GET /\(path) with Authorization: DPoP + DPoP proof")
        }
    }

    func attackerWithStolenToken() async {
        await busy {
            guard let accessToken else { return }
            let attackerKey = DPoPKey()
            log.add("😈 An attacker copied your access token", """
            Maybe from a log, a proxy, or a compromised server. With a Bearer token that
            would be game over. Here the attacker must also send a DPoP proof, so it signs
            one with its OWN key (it doesn't have yours):

              attacker jkt = \(attackerKey.thumbprint)
              token bound to \(boundJkt ?? "?")
            """, .attack)
            let proof = attackerKey.proof(method: "GET", url: url("api/profile"), accessToken: accessToken)
            await get("api/profile", scheme: "DPoP", token: accessToken, proof: proof.jwt,
                      title: "😈 Attacker: GET /api/profile with the stolen token + its own proof", kind: .attack)
        }
    }

    func downgradeToBearer() async {
        await busy {
            guard let accessToken else { return }
            await get("api/profile", scheme: "Bearer", token: accessToken, proof: nil,
                      title: "😈 Send the token as plain Bearer, no proof (downgrade attack)", kind: .attack)
        }
    }

    func replayLastProof() async {
        await busy {
            guard let accessToken, let lastProof else { return }
            log.add("😈 Replay the last proof", """
            An attacker who sees one complete request (token + proof) re-sends it unchanged.
            The signature is valid, but the server remembers every proof's jti.
            """, .attack)
            await get(lastProof.path, scheme: "DPoP", token: accessToken, proof: lastProof.jwt,
                      title: "😈 GET /\(lastProof.path) with a proof that was already used", kind: .attack)
        }
    }

    func proofForWrongURL() async {
        await busy {
            guard let accessToken else { return }
            let proof = key.proof(method: "GET", url: url("api/notes"), accessToken: accessToken)
            log.add("😈 Reuse a proof on a different URL", """
            A real proof, signed by the right key, but made for GET /api/notes (htu).
            Sending it to /api/profile instead.
            """, .attack)
            await get("api/profile", scheme: "DPoP", token: accessToken, proof: proof.jwt,
                      title: "😈 GET /api/profile with a proof for /api/notes", kind: .attack)
        }
    }

    func generateNewKey() {
        key = DPoPKey()
        log.add("Generated a new key pair", """
        new jkt = \(key.thumbprint)
        \(boundJkt.map { "The current token is still bound to \($0).\nNobody holds that private key any more, so the token is now unusable: try calling the API. Log in again to bind a new token to the new key." } ?? "")
        """)
    }

    // MARK: - Helpers

    private func url(_ path: String) -> URL {
        LabConfig.apiBaseURL.appending(path: path)
    }

    private func get(_ path: String, scheme: String, token: String, proof: String?, title: String,
                     kind: LogEntry.Kind = .info) async {
        var request = URLRequest(url: url(path))
        request.setValue("\(scheme) \(token)", forHTTPHeaderField: "Authorization")
        if let proof { request.setValue(proof, forHTTPHeaderField: "DPoP") }
        log.add(title, """
        GET \(request.url!.absoluteString)
        Authorization: \(scheme) \(token)
        DPoP: \(proof.map { "\($0.prefix(40))…" } ?? "(none)")
        """, kind)

        guard let response = await log.send(request) else { return }
        log.add("API responded \(response.status)", LabHTTP.describe(response),
                response.status == 200 ? .success : .failure)
    }

    private func busy(_ work: () async -> Void) async {
        isBusy = true
        defer { isBusy = false }
        await work()
    }
}
