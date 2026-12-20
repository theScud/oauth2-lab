import SwiftUI

struct PasskeyView: View {
    @State private var flow = PasskeyFlow()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    TextField("Username", text: $flow.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Password", text: $flow.password)
                    Button("Create a passkey for this account") { Task { await flow.registerPasskey() } }
                } header: {
                    Text("1 · One-time setup")
                } footer: {
                    Text("Proves who you are with the lab password once, then saves a passkey for \(LabConfig.relyingPartyID) on this device.")
                }

                Section {
                    Button {
                        Task { await flow.signIn() }
                    } label: {
                        Label("Sign in with passkey", systemImage: "person.badge.key")
                    }
                } header: {
                    Text("2 · Sign in")
                } footer: {
                    Text("Native: no web page, no password, no client secret. Uses the hosted lab servers.")
                }

                Section("Access token") {
                    if let token = flow.accessToken {
                        Text(token)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                        if let name = flow.signedInAs { LabeledContent("Signed in as", value: name) }
                        Button("GET /api/profile") { Task { await flow.callAPI("api/profile") } }
                        Button("GET /api/notes") { Task { await flow.callAPI("api/notes") } }
                    } else {
                        Text("None yet").foregroundStyle(.secondary)
                    }
                }

                FlowLogSection(log: flow.log, placeholder: "Create a passkey (once), then sign in with it.")
            }
            .navigationTitle("Passkey Demo")
            .disabled(flow.isBusy)
        }
    }
}

#Preview {
    PasskeyView()
}
