import CryptoKit
import Foundation
import Security

/// PKCE helpers (RFC 7636).
///
///   code_verifier  = high-entropy random string. The "real secret picture".
///                    Stays in this app's memory until the token request.
///   code_challenge = BASE64URL(SHA256(code_verifier)). The "blurry picture".
///                    Safe to send through the browser: SHA-256 can't be reversed.
enum PKCE {
    /// 32 random bytes -> 43 base64url characters (RFC 7636 §4.1 allows 43–128).
    static func makeVerifier() -> String {
        randomBase64URL(byteCount: 32)
    }

    /// RFC 7636 §4.2, method S256.
    static func challenge(for verifier: String) -> String {
        Data(SHA256.hash(data: Data(verifier.utf8))).base64URLEncodedString()
    }

    /// Also used for `state`.
    static func randomBase64URL(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return Data(bytes).base64URLEncodedString()
    }
}

extension Data {
    /// Base64 with the URL-safe alphabet and no padding (RFC 4648 §5).
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes base64url (no padding), e.g. a WebAuthn challenge from the server.
    init?(base64URLEncoded string: String) {
        var base64 = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        self.init(base64Encoded: base64)
    }
}
