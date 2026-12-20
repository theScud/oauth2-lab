import AuthenticationServices
import UIKit

/// async/await wrapper around ASAuthorizationController, for passkeys.
///
/// iOS shows its own sheet ("Use Face ID to sign in to oauth2-lab-…onrender.com?").
/// The private key never comes near this app: the Secure Enclave signs, and the
/// app only gets back the public key (registration) or a signature (login).
@MainActor
final class PasskeyAuthenticator: NSObject {
    private var continuation: CheckedContinuation<ASAuthorization, Error>?
    private let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: LabConfig.relyingPartyID)

    /// WebAuthn "create": make a new key pair for this account on this device.
    func register(challenge: Data, userID: Data, name: String) async throws -> ASAuthorizationPlatformPublicKeyCredentialRegistration {
        let request = provider.createCredentialRegistrationRequest(challenge: challenge, name: name, userID: userID)
        request.userVerificationPreference = .required // Face ID / passcode, not just "a tap"
        request.attestationPreference = .none
        guard let credential = try await perform(request).credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration
        else { throw PasskeyError.unexpectedCredential }
        return credential
    }

    /// WebAuthn "get": sign the server's challenge with an existing passkey.
    /// No allowedCredentials: iOS lists every passkey this device has for the domain.
    func assert(challenge: Data) async throws -> ASAuthorizationPlatformPublicKeyCredentialAssertion {
        let request = provider.createCredentialAssertionRequest(challenge: challenge)
        request.userVerificationPreference = .required
        guard let credential = try await perform(request).credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion
        else { throw PasskeyError.unexpectedCredential }
        return credential
    }

    private func perform(_ request: ASAuthorizationRequest) async throws -> ASAuthorization {
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }
}

enum PasskeyError: LocalizedError {
    case unexpectedCredential

    var errorDescription: String? { "iOS returned an unexpected credential type" }
}

extension PasskeyAuthenticator: ASAuthorizationControllerDelegate {
    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        continuation?.resume(returning: authorization)
        continuation = nil
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        continuation?.resume(throwing: error)
        continuation = nil
    }
}

extension PasskeyAuthenticator: ASAuthorizationControllerPresentationContextProviding {
    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
        return windows.first(where: \.isKeyWindow) ?? windows.first ?? ASPresentationAnchor()
    }
}
