import AuthenticationServices
import SwiftUI

struct DPoPView: View {
    @State private var flow = DPoPFlow()
    @Environment(\.webAuthenticationSession) private var webAuthenticationSession

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Algorithm", value: "ES256 (P-256)")
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Thumbprint (jkt)")
                        Text(flow.key.thumbprint)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    Button("Generate new key") { flow.generateNewKey() }
                } header: {
                    Text("This app's DPoP key")
                } footer: {
                    Text("The private key never leaves the app. Each request carries a fresh proof signed with it, so whoever holds only the token can't use it.")
                }

                Section("Login") {
                    Button("Log in with OAuth Lab (DPoP)") {
                        Task { await flow.logIn(with: webAuthenticationSession) }
                    }
                }

                Section("Access token") {
                    if let token = flow.accessToken {
                        Text(token)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                        LabeledContent("token_type", value: flow.tokenType ?? "")
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Bound to jkt")
                            Text(flow.boundJkt ?? "")
                                .font(.caption.monospaced())
                                .foregroundStyle(flow.boundJkt == flow.key.thumbprint ? Color.secondary : Color.red)
                        }
                        Button("GET /api/profile (with proof)") { Task { await flow.callAPI("api/profile") } }
                        Button("GET /api/notes (with proof)") { Task { await flow.callAPI("api/notes") } }
                    } else {
                        Text("None yet").foregroundStyle(.secondary)
                    }
                }

                Section {
                    Button("Attacker uses the stolen token") { Task { await flow.attackerWithStolenToken() } }
                    Button("Send the token as Bearer") { Task { await flow.downgradeToBearer() } }
                    Button("Replay the last proof") { Task { await flow.replayLastProof() } }
                        .disabled(!flow.canReplay)
                    Button("Proof made for another URL") { Task { await flow.proofForWrongURL() } }
                } header: {
                    Text("Attacks")
                } footer: {
                    Text("Each should fail with 401. Read the WWW-Authenticate header in the log for the reason.")
                }
                .disabled(flow.accessToken == nil)

                FlowLogSection(log: flow.log, placeholder: "Tap “Log in with OAuth Lab (DPoP)” to start.")
            }
            .navigationTitle("DPoP Demo")
            .disabled(flow.isBusy)
        }
    }
}

#Preview {
    DPoPView()
}
