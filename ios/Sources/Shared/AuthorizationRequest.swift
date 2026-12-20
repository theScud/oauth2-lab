import AuthenticationServices
import Foundation
import SwiftUI // WebAuthenticationSession is the SwiftUI wrapper around ASWebAuthenticationSession

struct AuthorizationResult {
    let code: String
    let verifier: String
}

/// Steps 1–3 of the Authorization Code + PKCE flow, shared by both screens:
/// build the request, let the user sign in at the AS in a browser sheet, and
/// check the callback. Returns the code and the PKCE verifier to redeem it with,
/// or nil (after logging why).
@MainActor
func runAuthorizationRequest(session: WebAuthenticationSession, log: FlowLog) async -> AuthorizationResult? {
    // ── Step 1: build the authorization request ─────────────────────────────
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

    log.add("Step 1 · Open the authorization endpoint in a secure browser sheet", """
    Generated on this device, kept in memory:
      state          = \(state)
      code_verifier  = \(verifier)
                       ↑ the real picture. NOT sent now.

    code_challenge = BASE64URL(SHA256(code_verifier))
                   = \(challenge)
                     ↑ the blurry picture. Sent in the URL below.

    \(LabHTTP.pretty(authorizationURL))
    """)

    // ── Step 2: user signs in at the AS, inside ASWebAuthenticationSession ───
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
        log.add("Login cancelled", "The sheet was closed before finishing.", .failure)
        return nil
    } catch {
        log.add("Could not complete the login sheet", error.localizedDescription, .failure)
        return nil
    }
    log.add("Step 2 · (inside the browser sheet — this app never saw it)",
            "You typed your password into the authorization server's page.\nThe app can't read that sheet.")

    // ── Step 3: the AS redirected to our custom scheme ──────────────────────
    let params = LabHTTP.queryItems(of: callbackURL)
    log.add("Step 3 · Sheet closed with the callback URL", LabHTTP.pretty(callbackURL))

    guard params["state"] == state else {
        log.add("⛔ REJECTED: state mismatch", "expected \(state)\nreceived \(params["state"] ?? "(none)")", .failure)
        return nil
    }
    if let error = params["error"] {
        log.add("Authorization failed: \(error)", params["error_description"] ?? "", .failure)
        return nil
    }
    guard let code = params["code"] else {
        log.add("No code in the callback", "", .failure)
        return nil
    }
    return AuthorizationResult(code: code, verifier: verifier)
}

/// The authorization_code token request a public client sends: client_id
/// identifies it, code_verifier proves it started this flow. No secret.
func tokenRequestForm(code: String, verifier: String) -> [(String, String)] {
    [
        ("grant_type", "authorization_code"),
        ("client_id", LabConfig.clientID),
        ("code", code),
        ("redirect_uri", LabConfig.redirectURI),
        ("code_verifier", verifier),
    ]
}
