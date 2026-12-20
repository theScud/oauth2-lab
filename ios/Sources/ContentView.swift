import AuthenticationServices
import SwiftUI

struct ContentView: View {
    @State private var flow = OAuthFlow()
    @Environment(\.webAuthenticationSession) private var webAuthenticationSession

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("client_id", value: LabConfig.clientID)
                    LabeledContent("client_secret", value: "none")
                    LabeledContent("redirect_uri", value: LabConfig.redirectURI)
                } header: {
                    Text("This app (public client)")
                } footer: {
                    Text("Nothing secret is compiled into the app. Each login proves itself with a fresh PKCE code_verifier instead.")
                }

                Section("Experiment") {
                    Picker("Mode", selection: $flow.attackMode) {
                        ForEach(AttackMode.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    Text(flow.attackMode.explanation)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Button("Log in with OAuth Lab") {
                        Task { await flow.logIn(with: webAuthenticationSession) }
                    }
                    Button("Replay last code") {
                        Task { await flow.replayLastCode() }
                    }
                    .disabled(!flow.canReplay)
                }

                Section("Access token") {
                    if let token = flow.accessToken {
                        Text(token)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                        LabeledContent("scope", value: flow.grantedScope ?? "")
                        Button("GET /api/profile") { Task { await flow.callAPI("api/profile") } }
                        Button("GET /api/notes") { Task { await flow.callAPI("api/notes") } }
                    } else {
                        Text("None yet").foregroundStyle(.secondary)
                    }
                }

                Section {
                    if flow.log.isEmpty {
                        Text("Tap “Log in with OAuth Lab” to start.").foregroundStyle(.secondary)
                    }
                    ForEach(Array(flow.log.enumerated()), id: \.element.id) { index, entry in
                        LogRow(number: index + 1, entry: entry)
                    }
                } header: {
                    HStack {
                        Text("Flow log")
                        Spacer()
                        Button("Clear") { flow.clear() }
                            .font(.caption)
                    }
                }
            }
            .navigationTitle("PKCE Demo")
            .disabled(flow.isBusy)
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

#Preview {
    ContentView()
}
