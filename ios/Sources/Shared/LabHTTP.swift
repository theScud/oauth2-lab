import Foundation

/// Small HTTP and formatting helpers shared by both screens.
enum LabHTTP {
    struct Response {
        let status: Int
        let json: [String: Any]
        let wwwAuthenticate: String?
    }

    @MainActor
    static func send(_ request: URLRequest) async throws -> Response {
        let (data, urlResponse) = try await URLSession.shared.data(for: request)
        let http = urlResponse as? HTTPURLResponse
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        return Response(status: http?.statusCode ?? 0, json: json,
                        wwwAuthenticate: http?.value(forHTTPHeaderField: "WWW-Authenticate"))
    }

    /// application/x-www-form-urlencoded body, as OAuth's token endpoint expects.
    static func formBody(_ pairs: [(String, String)]) -> Data {
        // RFC 3986 unreserved characters only; everything else is percent-encoded.
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        func encode(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: unreserved) ?? s }
        return Data(pairs.map { "\(encode($0.0))=\(encode($0.1))" }.joined(separator: "&").utf8)
    }

    static func describe(_ pairs: [(String, String)]) -> String {
        pairs.map { "  \($0.0.padded()) = \($0.1)" }.joined(separator: "\n")
    }

    static func pretty(_ url: URL) -> String {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return url.absoluteString }
        var base = components
        base.query = nil
        return ([base.string ?? url.absoluteString] + describe((components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
            .split(separator: "\n").map(String.init)).joined(separator: "\n")
    }

    static func prettyJSON(_ json: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: json,
                                                     options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        else { return "\(json)" }
        return String(decoding: data, as: UTF8.self)
    }

    static func queryItems(of url: URL) -> [String: String] {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        return Dictionary(items.map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
    }

    /// "WWW-Authenticate: …" line plus the JSON body, for logging API responses.
    static func describe(_ response: Response) -> String {
        (response.wwwAuthenticate.map { "WWW-Authenticate: \($0)\n\n" } ?? "") + prettyJSON(response.json)
    }
}

extension String {
    func padded(_ width: Int = 22) -> String {
        padding(toLength: max(width, count), withPad: " ", startingAt: 0)
    }
}
