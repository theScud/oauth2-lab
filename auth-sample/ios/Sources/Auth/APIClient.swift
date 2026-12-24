import Foundation

/// Calls to protected APIs (the notes services and the account API): attach the
/// right token for the resource, and on a 401 get a new one and retry once.
@MainActor
struct APIClient {
    let http: HTTPClient
    let tokens: TokenManager

    func get<T: Decodable>(_ url: URL, resource: String, as type: T.Type) async throws -> T {
        try decode(try await send("GET", url, resource: resource), as: type)
    }

    func send<T: Decodable>(_ method: String, _ url: URL, form: [(String, String)], resource: String, as type: T.Type) async throws -> T {
        try decode(try await send(method, url, form: form, resource: resource), as: type)
    }

    private func send(_ method: String, _ url: URL, form: [(String, String)]? = nil, resource: String) async throws -> HTTPClient.Response {
        var response = try await http.send(method, url, form: form, bearer: try await tokens.token(for: resource), useDPoP: true)
        if response.status == 401 {
            tokens.invalidate(resource)
            response = try await http.send(method, url, form: form, bearer: try await tokens.token(for: resource), useDPoP: true)
        }
        return response
    }

    private func decode<T: Decodable>(_ response: HTTPClient.Response, as type: T.Type) throws -> T {
        guard (200..<300).contains(response.status) else { throw LabError(status: response.status, json: response.json) }
        return try JSONDecoder.lab.decode(type, from: response.data)
    }
}

extension LabService {
    var profileURL: URL { URL(string: "\(resource)/api/profile")! }
    var notesURL: URL { URL(string: "\(resource)/api/notes")! }
}
