import CryptoKit
import Foundation

/// A DPoP key pair (RFC 9449) and the proofs it signs.
///
/// The private key never leaves this value: only proofs signed with it, and the
/// public half (inside each proof's header), go over the network.
///
/// Real apps: create the key with `SecureEnclave.P256.Signing.PrivateKey`, so it
/// can't be copied off the phone at all, even by malware on the device. The
/// Simulator has no Secure Enclave, so the lab uses a software key.
struct DPoPKey {
    private let privateKey = P256.Signing.PrivateKey()

    /// The public key as a JWK: the x and y coordinates of a point on the P-256 curve.
    var publicJWK: [String: String] {
        let raw = privateKey.publicKey.rawRepresentation // 64 bytes: x ‖ y
        return [
            "kty": "EC",
            "crv": "P-256",
            "x": raw.prefix(32).base64URLEncodedString(),
            "y": raw.suffix(32).base64URLEncodedString(),
        ]
    }

    /// RFC 7638 thumbprint ("jkt"): SHA-256 of the JWK's required members in
    /// alphabetical order, no spaces. The AS binds the token to this value.
    var thumbprint: String {
        let jwk = publicJWK
        let canonical = #"{"crv":"\#(jwk["crv"]!)","kty":"\#(jwk["kty"]!)","x":"\#(jwk["x"]!)","y":"\#(jwk["y"]!)"}"#
        return Data(SHA256.hash(data: Data(canonical.utf8))).base64URLEncodedString()
    }

    /// Signs a proof for ONE request. Pass the access token when calling an API,
    /// so the proof also says which token it goes with (the `ath` claim).
    func proof(method: String, url: URL, accessToken: String? = nil) -> DPoPProof {
        let header: [String: Any] = ["typ": "dpop+jwt", "alg": "ES256", "jwk": publicJWK]
        var payload: [String: Any] = [
            "jti": UUID().uuidString, // unique per proof, so a copied proof can't be replayed
            "htm": method, // HTTP method this proof is for
            "htu": Self.withoutQuery(url), // URL this proof is for
            "iat": Int(Date().timeIntervalSince1970), // when: proofs expire within a minute
        ]
        if let accessToken {
            payload["ath"] = Data(SHA256.hash(data: Data(accessToken.utf8))).base64URLEncodedString()
        }

        let signingInput = "\(Self.encode(header)).\(Self.encode(payload))"
        // ES256 = ECDSA P-256 with SHA-256. CryptoKit hashes the input for us, and
        // rawRepresentation is r ‖ s (64 bytes): exactly the JWS signature format.
        // Signing with an in-memory software key does not fail in practice.
        let signature = try! privateKey.signature(for: Data(signingInput.utf8))
        return DPoPProof(jwt: "\(signingInput).\(signature.rawRepresentation.base64URLEncodedString())",
                         header: Self.pretty(header), payload: Self.pretty(payload))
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

    private static func pretty(_ object: [String: Any]) -> String {
        let data = try! JSONSerialization.data(withJSONObject: object,
                                               options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        return String(decoding: data, as: UTF8.self)
    }
}

struct DPoPProof {
    let jwt: String
    let header: String
    let payload: String

    var explained: String {
        """
        header (contains the PUBLIC key):
        \(header)

        payload (which request this proof is for):
        \(payload)

        signed with the private key, which never leaves the app:
        \(jwt)
        """
    }
}
