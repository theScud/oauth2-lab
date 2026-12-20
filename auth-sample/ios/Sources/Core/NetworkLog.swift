import Foundation
import Observation

/// Every request the app makes, for the Debug tab. Reading it next to the
/// server logs is the fastest way to see what each OAuth step really sends.
@MainActor
@Observable
final class NetworkLog {
    struct Entry: Identifiable {
        let id = UUID()
        let date = Date()
        let request: String
        let status: Int
        let response: String
    }

    private(set) var entries: [Entry] = []

    func add(request: String, status: Int, response: String) {
        entries.insert(Entry(request: request, status: status, response: response), at: 0)
        if entries.count > 100 { entries.removeLast() }
    }

    func clear() { entries.removeAll() }
}
