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

    init(log: NetworkLog) {
        self.log = log
    }

    func send(_ method: String, _ url: URL, form: [(String, String)]? = nil, bearer: String? = nil) async throws -> Response {
        var request = URLRequest(url: url, timeoutInterval: 70) // the free Render servers take ~50 s to wake up
        request.httpMethod = method
        if let bearer { request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        if let form {
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data(form.map { "\(Self.encode($0.0))=\(Self.encode($0.1))" }.joined(separator: "&").utf8)
        }
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            log.add(request: Self.describe(method, url, form, bearer), status: status, response: Self.pretty(data))
            return Response(status: status, data: data)
        } catch {
            log.add(request: Self.describe(method, url, form, bearer), status: 0, response: error.localizedDescription)
            throw LabError(code: "network", message: "Can't reach the lab server (\(error.localizedDescription)). The hosted servers sleep when idle: try again in a minute.")
        }
    }

    // RFC 3986 unreserved characters only; everything else is percent-encoded.
    private static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    private static func encode(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: unreserved) ?? s }

    private static func describe(_ method: String, _ url: URL, _ form: [(String, String)]?, _ bearer: String?) -> String {
        var lines = ["\(method) \(url.absoluteString)"]
        if let bearer { lines.append("Authorization: Bearer \(bearer.prefix(10))…") }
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
