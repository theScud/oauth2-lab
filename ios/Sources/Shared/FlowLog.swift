import Observation
import SwiftUI

struct LogEntry: Identifiable {
    enum Kind { case info, success, failure, attack }

    let id = UUID()
    let title: String
    let detail: String
    let kind: Kind
}

/// The numbered list of steps each screen shows under "Flow log".
@MainActor
@Observable
final class FlowLog {
    private(set) var entries: [LogEntry] = []

    func add(_ title: String, _ detail: String = "", _ kind: LogEntry.Kind = .info) {
        entries.append(LogEntry(title: title, detail: detail, kind: kind))
    }

    func clear() {
        entries.removeAll()
    }

    /// Sends a request; on a network failure, logs it and returns nil.
    func send(_ request: URLRequest) async -> LabHTTP.Response? {
        do {
            return try await LabHTTP.send(request)
        } catch {
            add("Network error", """
            \(error.localizedDescription)

            Hosted lab: the servers sleep when idle, so the first request can take ~50 s. Try again.
            Local lab (useHostedServers = false): is `npm start` running?
            """, .failure)
            return nil
        }
    }
}

struct FlowLogSection: View {
    let log: FlowLog
    let placeholder: String

    var body: some View {
        Section {
            if log.entries.isEmpty {
                Text(placeholder).foregroundStyle(.secondary)
            }
            ForEach(Array(log.entries.enumerated()), id: \.element.id) { index, entry in
                LogRow(number: index + 1, entry: entry)
            }
        } header: {
            HStack {
                Text("Flow log")
                Spacer()
                Button("Clear") { log.clear() }
                    .font(.caption)
            }
        }
    }
}

private struct LogRow: View {
    let number: Int
    let entry: LogEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("\(number). \(entry.title)")
                .font(.subheadline.bold())
                .foregroundStyle(color)
            if !entry.detail.isEmpty {
                Text(entry.detail)
                    .font(.caption2.monospaced())
                    .textSelection(.enabled)
            }
        }
        .padding(.vertical, 4)
    }

    private var color: Color {
        switch entry.kind {
        case .info: .primary
        case .success: .green
        case .failure: .red
        case .attack: .purple
        }
    }
}
