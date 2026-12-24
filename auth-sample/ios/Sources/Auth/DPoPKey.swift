import CryptoKit
import Foundation

/// The app's DPoP key (RFC 9449): it signs a small proof with every token request
/// and every API call, so a stolen access token is useless without this key.
///
/// The same key must be used for the whole login. The refresh token is bound to its
/// thumbprint (the server refuses a refresh signed by any other key), so the key is
/// saved in the Keychain and loaded again on each launch.
///
/// Software key, not Secure Enclave: the Simulator has no Secure Enclave, and this
/// sample has to run there. A production app would create the key with
/// `SecureEnclave.P256.Signing.PrivateKey` so it can't be copied off the phone.
struct DPoPKey {
    private let privateKey: P256.Signing.PrivateKey

    /// The key saved in the Keychain, or a new one on first launch.
    static func loadOrCreate(_ keychain: Keychain) -> DPoPKey {
        if let saved = keychain.get("dpop_key"),
           let raw = Data(base64Encoded: saved),
           let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) {
            return DPoPKey(privateKey: key)
        }
        let key = P256.Signing.PrivateKey()
        keychain.set(key.rawRepresentation.base64EncodedString(), for: "dpop_key")
        return DPoPKey(privateKey: key)
    }

    /// The public key as a JWK: the x and y coordinates of a point on the P-256 curve.
    private var publicJWK: [String: String] {
        let raw = privateKey.publicKey.rawRepresentation // 64 bytes: x ‖ y
        return [
            "kty": "EC",
            "crv": "P-256",
            "x": raw.prefix(32).base64URLEncodedString(),
            "y": raw.suffix(32).base64URLEncodedString(),
        ]
    }

    /// Signs a proof for ONE request. `accessToken` is set when calling an API: the
    /// proof then carries `ath`, a hash of the token, so it can't be reused with another.
    func proof(method: String, url: URL, accessToken: String? = nil) -> String {
        let header: [String: Any] = ["typ": "dpop+jwt", "alg": "ES256", "jwk": publicJWK]
        var payload: [String: Any] = [
            "jti": UUID().uuidString, // unique per proof, so a copied proof can't be replayed
            "htm": method, // the HTTP method this proof is for
            "htu": Self.withoutQuery(url), // the URL this proof is for
            "iat": Int(Date().timeIntervalSince1970), // proofs are only valid for a short time
        ]
        if let accessToken {
            payload["ath"] = Data(SHA256.hash(data: Data(accessToken.utf8))).base64URLEncodedString()
        }
        let signingInput = "\(Self.encode(header)).\(Self.encode(payload))"
        // ES256 = ECDSA P-256 with SHA-256. CryptoKit hashes the input, and rawRepresentation
        // is r ‖ s (64 bytes), the JWS signature format.
        let signature = try! privateKey.signature(for: Data(signingInput.utf8))
        return "\(signingInput).\(signature.rawRepresentation.base64URLEncodedString())"
    }

    private static func withoutQuery(_ url: URL) -> String {
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        components.query = nil
        components.fragment = nil
        return components.string!
    }

    private static func encode(_ object: [String: Any]) -> String {
        let data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        return data.base64URLEncodedString()
    }
}
