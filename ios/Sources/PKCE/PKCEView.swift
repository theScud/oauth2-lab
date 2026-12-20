import AuthenticationServices
import SwiftUI

struct PKCEView: View {
    @State private var flow = PKCEFlow()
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

                Section("Access token (Bearer)") {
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

                FlowLogSection(log: flow.log, placeholder: "Tap “Log in with OAuth Lab” to start.")
            }
            .navigationTitle("PKCE Demo")
            .disabled(flow.isBusy)
        }
    }
}

#Preview {
    PKCEView()
}
