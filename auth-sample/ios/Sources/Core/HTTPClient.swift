import Foundation

/// Form-encoded requests, as OAuth endpoints expect, logged to the NetworkLog.
@MainActor
final class HTTPClient {
    struct Response {
        let status: Int
        let data: Data
        var json: [String: Any] { (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:] }
    }

    let log: NetworkLog
    let dpop: DPoPKey

    init(log: NetworkLog, dpop: DPoPKey) {
        self.log = log
        self.dpop = dpop
    }

    /// `bearer`: an access token to send. `useDPoP`: sign a proof with the app's key and
    /// send the token as `Authorization: DPoP` (RFC 9449). Token-endpoint calls set
    /// `useDPoP` without a bearer, so the server binds the tokens it issues to this key.
    func send(_ method: String, _ url: URL, form: [(String, String)]? = nil, bearer: String? = nil, useDPoP: Bool = false) async throws -> Response {
        var request = URLRequest(url: url, timeoutInterval: 70) // the free Render servers take ~50 s to wake up
        request.httpMethod = method
        if let bearer {
            request.setValue("\(useDPoP ? "DPoP" : "Bearer") \(bearer)", forHTTPHeaderField: "Authorization")
        }
        if useDPoP {
            request.setValue(dpop.proof(method: method, url: url, accessToken: bearer), forHTTPHeaderField: "DPoP")
        }
        if let form {
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data(form.map { "\(Self.encode($0.0))=\(Self.encode($0.1))" }.joined(separator: "&").utf8)
        }
        let shown = Self.describe(method, url, form, bearer, useDPoP)
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            log.add(request: shown, status: status, response: Self.pretty(data))
            return Response(status: status, data: data)
        } catch {
            log.add(request: shown, status: 0, response: error.localizedDescription)
            throw LabError(code: "network", message: "Can't reach the lab server (\(error.localizedDescription)). The hosted servers sleep when idle: try again in a minute.")
        }
    }

    // RFC 3986 unreserved characters only; everything else is percent-encoded.
    private static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    private static func encode(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: unreserved) ?? s }

    private static func describe(_ method: String, _ url: URL, _ form: [(String, String)]?, _ bearer: String?, _ useDPoP: Bool) -> String {
        var lines = ["\(method) \(url.absoluteString)"]
        if let bearer { lines.append("Authorization: \(useDPoP ? "DPoP" : "Bearer") \(bearer.prefix(10))…") }
        if useDPoP { lines.append("DPoP: <proof signed by the app's key>") }
        for (key, value) in form ?? [] {
            // Secrets stay out of the log, even a debug one.
            let shown = key == "password" ? "••••••" : (value.count > 40 ? "\(value.prefix(16))…" : value)
            lines.append("  \(key) = \(shown)")
        }
        return lines.joined(separator: "\n")
    }

    static func pretty(_ data: Data) -> String {
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let pretty = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        else { return String(decoding: data, as: UTF8.self) }
        return String(decoding: pretty, as: UTF8.self)
    }
}
