import AuthenticationServices
import Foundation
import Observation

/// Screen 3: log in with a passkey, natively. No web page, no client secret, no password.
///
/// Built on draft-ietf-oauth-first-party-apps ("OAuth 2.0 for First-Party
/// Applications"). Allowed only because this app and the AS belong to the same
/// organisation: a third-party app must keep using the browser (PKCE tab).
///
///   1. POST /authorize-challenge  (client_id, scope, PKCE)  -> "insufficient_authorization" + passkey challenge
///   2. Face ID: the passkey signs the challenge
///   3. POST /authorize-challenge  (auth_session + signature) -> authorization_code
///   4. POST /token                (code + code_verifier)     -> access token
@MainActor
@Observable
final class PasskeyFlow {
    let log = FlowLog()
    var username = "alice"
    var password = "wonderland"
    private(set) var accessToken: String?
    private(set) var signedInAs: String?
    private(set) var isBusy = false

    private let authenticator = PasskeyAuthenticator()
    private var endpoint: (String) -> URL { { LabConfig.passkeyAuthServer.appending(path: $0) } }

    // MARK: - Registration (once per account per device)

    func registerPasskey() async {
        await busy {
            log.clear()
            // ── R1: prove who you are, get a challenge ─────────────────────────
            let form = [("username", username), ("password", password)]
            log.add("R1 · Ask the AS for registration options", """
            POST \(endpoint("passkey/register/options").absoluteString)
            \(LabHTTP.describe([("username", username), ("password", "••••••")]))

            A passkey is added to an account that already exists, so we prove who we
            are once. (A real app does this right after sign-up or a normal sign-in.)
            After this, the password is never needed again.
            """)
            guard let options = await post("passkey/register/options", form) else { return }
            guard options.status == 200,
                  let challenge = options.json["challenge"] as? String,
                  let session = options.json["registration_session"] as? String,
                  let user = options.json["user"] as? [String: Any],
                  let userHandle = user["id"] as? String
            else {
                return log.add("AS responded \(options.status)", LabHTTP.prettyJSON(options.json), .failure)
            }
            log.add("R2 · AS responded 200", LabHTTP.prettyJSON(options.json) + """


            rp.id      = the domain this passkey will belong to
            user.id    = opaque account id stored inside the passkey
            challenge  = random bytes we must sign, so the reply can't be a replay
            """)

            // ── R3: the device creates a key pair ──────────────────────────────
            let credential: ASAuthorizationPlatformPublicKeyCredentialRegistration
            do {
                credential = try await authenticator.register(
                    challenge: Data(base64URLEncoded: challenge) ?? Data(),
                    userID: Data(userHandle.utf8),
                    name: username)
            } catch {
                return logPasskeyError(error)
            }
            log.add("R3 · Face ID ✓ — the Secure Enclave made a new key pair", """
            credential id      = \(credential.credentialID.base64URLEncodedString())
            clientDataJSON     = \(String(decoding: credential.rawClientDataJSON, as: UTF8.self))
            attestationObject  = \(credential.rawAttestationObject?.count ?? 0) bytes of CBOR, containing the PUBLIC key

            The private key stays in the Secure Enclave (and syncs via iCloud Keychain,
            end-to-end encrypted). Neither this app nor the server ever sees it.
            """, .success)

            // ── R4: send the public key to the AS ──────────────────────────────
            let registration = [
                ("registration_session", session),
                ("credential_id", credential.credentialID.base64URLEncodedString()),
                ("client_data_json", credential.rawClientDataJSON.base64URLEncodedString()),
                ("attestation_object", credential.rawAttestationObject?.base64URLEncodedString() ?? ""),
            ]
            log.add("R4 · Send the public key to the AS", """
            POST \(endpoint("passkey/register").absoluteString)
            \(LabHTTP.describe(registration.map { ($0.0, "\($0.1.prefix(32))…") }))
            """)
            guard let stored = await post("passkey/register", registration) else { return }
            if stored.status == 200 {
                log.add("R5 · Passkey registered ✅", LabHTTP.prettyJSON(stored.json) + """


                The AS stored: credential id -> (\(username), public key).
                Now tap “Sign in with passkey”. The password fields aren't used for that.
                """, .success)
            } else {
                log.add("AS rejected the passkey (\(stored.status))", LabHTTP.prettyJSON(stored.json), .failure)
            }
        }
    }

    // MARK: - Login

    func signIn() async {
        await busy {
            log.clear()
            accessToken = nil
            signedInAs = nil

            // ── Step 1: ask to sign in, with PKCE ──────────────────────────────
            let verifier = PKCE.makeVerifier()
            let start = [
                ("client_id", LabConfig.clientID),
                ("scope", LabConfig.scope),
                ("code_challenge", PKCE.challenge(for: verifier)),
                ("code_challenge_method", "S256"),
            ]
            log.add("Step 1 · Start: POST /authorize-challenge", """
            POST \(endpoint("authorize-challenge").absoluteString)
            \(LabHTTP.describe(start))

            Like GET /authorize, but called directly by the app: no browser and no
            redirect_uri. No client_secret either: this app is a public client.
            PKCE still ties the code we'll get to this app instance.
            """)
            guard let first = await post("authorize-challenge", start) else { return }
            guard first.json["error"] as? String == "insufficient_authorization",
                  let authSession = first.json["auth_session"] as? String,
                  let passkey = first.json["passkey"] as? [String: Any],
                  let challenge = passkey["challenge"] as? String
            else {
                return log.add("AS responded \(first.status)", LabHTTP.prettyJSON(first.json), .failure)
            }
            log.add("Step 2 · AS responded \(first.status): insufficient_authorization", LabHTTP.prettyJSON(first.json) + """


            Not a failure: "I need the user to authenticate first".
            auth_session = this login attempt's handle (single use)
            passkey      = how this AS wants it done: sign this challenge
            """)

            // ── Step 3: Face ID, the passkey signs ─────────────────────────────
            let assertion: ASAuthorizationPlatformPublicKeyCredentialAssertion
            do {
                assertion = try await authenticator.assert(challenge: Data(base64URLEncoded: challenge) ?? Data())
            } catch {
                return logPasskeyError(error)
            }
            log.add("Step 3 · Face ID ✓ — the passkey signed the challenge", """
            credential id     = \(assertion.credentialID.base64URLEncodedString())
            clientDataJSON    = \(String(decoding: assertion.rawClientDataJSON, as: UTF8.self))
            authenticatorData = \(assertion.rawAuthenticatorData.count) bytes: SHA256(rp id) | flags | counter
            signature         = ECDSA P-256 over authenticatorData + SHA256(clientDataJSON)

            iOS wrote clientDataJSON, not this app. Its "origin" is the AS's domain, and
            iOS only allowed that because the domain lists this app's ID. A phishing
            site or app on another domain can't get a signature for this domain.
            """, .success)

            // ── Step 4: hand the signature to the AS ───────────────────────────
            let finish = [
                ("auth_session", authSession),
                ("credential_id", assertion.credentialID.base64URLEncodedString()),
                ("client_data_json", assertion.rawClientDataJSON.base64URLEncodedString()),
                ("authenticator_data", assertion.rawAuthenticatorData.base64URLEncodedString()),
                ("signature", assertion.signature.base64URLEncodedString()),
                ("user_handle", String(decoding: assertion.userID, as: UTF8.self)),
            ]
            log.add("Step 4 · Finish: POST /authorize-challenge with the assertion", """
            POST \(endpoint("authorize-challenge").absoluteString)
            \(LabHTTP.describe(finish.map { ($0.0, "\($0.1.prefix(32))…") }))
            """)
            guard let second = await post("authorize-challenge", finish) else { return }
            guard second.status == 200, let code = second.json["authorization_code"] as? String else {
                return log.add("AS responded \(second.status)", LabHTTP.prettyJSON(second.json), .failure)
            }
            log.add("Step 5 · AS verified the signature → authorization code", LabHTTP.prettyJSON(second.json) + """


            The AS looked up the public key for this credential id and checked the
            signature, the challenge, the origin and the Face ID flag. Same kind of code
            as the browser flow returns, delivered in a response body instead of a redirect.
            """, .success)

            // ── Step 6: the ordinary token request ─────────────────────────────
            let tokenForm = [
                ("grant_type", "authorization_code"),
                ("client_id", LabConfig.clientID),
                ("code", code),
                ("code_verifier", verifier),
            ]
            log.add("Step 6 · Exchange the code: POST /token", """
            POST \(endpoint("token").absoluteString)
            \(LabHTTP.describe(tokenForm))

            Identical to the PKCE tab's token request, minus redirect_uri (there was none).
            """)
            guard let token = await post("token", tokenForm) else { return }
            guard token.status == 200, let access = token.json["access_token"] as? String else {
                return log.add("Token endpoint responded \(token.status)", LabHTTP.prettyJSON(token.json), .failure)
            }
            accessToken = access
            log.add("Step 7 · Access token ✅", LabHTTP.prettyJSON(token.json) + """


            Signed in with: no web page, no password, no client secret.
            """, .success)
        }
    }

    // MARK: - API

    func callAPI(_ path: String) async {
        await busy {
            guard let accessToken else { return }
            var request = URLRequest(url: LabConfig.passkeyResourceServer.appending(path: path))
            request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
            log.add("GET /\(path)", "Authorization: Bearer \(accessToken.prefix(12))…")
            guard let response = await log.send(request) else { return }
            if path == "api/profile", response.status == 200 { signedInAs = response.json["name"] as? String }
            log.add("API responded \(response.status)", LabHTTP.describe(response), response.status == 200 ? .success : .failure)
        }
    }

    // MARK: - Helpers

    private func post(_ path: String, _ form: [(String, String)]) async -> LabHTTP.Response? {
        var request = URLRequest(url: endpoint(path))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = LabHTTP.formBody(form)
        return await log.send(request)
    }

    private func logPasskeyError(_ error: Error) {
        if let error = error as? ASAuthorizationError, error.code == .canceled {
            return log.add("Cancelled", "The passkey sheet was dismissed, or this device has no passkey for \(LabConfig.relyingPartyID) yet: register one first.", .failure)
        }
        log.add("Passkey error", """
        \(error.localizedDescription)

        "not associated with domain" means iOS couldn't confirm this app may use
        passkeys for \(LabConfig.relyingPartyID). Check:
          • Project.swift was generated with TUIST_TEAM_ID=<your team> (paid Apple
            Developer account: free teams can't use Associated Domains)
          • the AS lists <team>.com.oauthlab.demo in APPLE_APP_IDS:
            \(LabConfig.passkeyAuthServer.absoluteString)/.well-known/apple-app-site-association
        """, .failure)
    }

    private func busy(_ work: () async -> Void) async {
        isBusy = true
        defer { isBusy = false }
        await work()
    }
}
