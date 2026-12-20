import Foundation

/// One service the single login gives access to. `resource` is its RFC 8707
/// resource indicator: tokens for it carry aud = this URI.
struct LabService: Codable, Hashable, Identifiable {
    let id: String
    let name: String
    let resource: String
}

struct TokenResponse: Decodable {
    let accessToken: String
    let tokenType: String
    let expiresIn: Int
    let scope: String?
    let refreshToken: String?
    let issuedTokenType: String? // set by token exchange (RFC 8693)
}

struct Account: Decodable {
    let sub: String
    let name: String
    let email: String?
    let emailVerified: Bool
    let phone: String?
    let phoneVerified: Bool
    let hasPassword: Bool
    let totpEnabled: Bool
}

struct Profile: Decodable {
    let service: String
    let serviceName: String
    let sub: String
    let displayName: String
    let bio: String
}

struct NotesResponse: Decodable {
    let notes: [String]
}

struct OutboxMessage: Decodable, Identifiable {
    let channel: String
    let to: String?
    let text: String
    let at: String
    var id: String { at + text }

    /// The 6-digit code in the message, if any.
    var code: String? {
        text.firstMatch(of: /\b(\d{6})\b/).map { String($0.1) }
    }
}

/// An OAuth-style error response: { "error": "...", "error_description": "..." }.
struct LabError: LocalizedError {
    let code: String
    let message: String
    var attemptsLeft: Int?
    var status = 0

    var errorDescription: String? {
        attemptsLeft.map { "\(message) (\($0) attempts left)" } ?? message
    }

    static let signedOut = LabError(code: "signed_out", message: "Your session has ended. Sign in again.")

    init(code: String, message: String, attemptsLeft: Int? = nil, status: Int = 0) {
        self.code = code
        self.message = message
        self.attemptsLeft = attemptsLeft
        self.status = status
    }

    init(status: Int, json: [String: Any]) {
        self.init(
            code: json["error"] as? String ?? "http_\(status)",
            message: json["error_description"] as? String ?? "The server responded \(status)",
            attemptsLeft: json["attempts_left"] as? Int,
            status: status)
    }
}

extension JSONDecoder {
    static let lab: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }()
}
