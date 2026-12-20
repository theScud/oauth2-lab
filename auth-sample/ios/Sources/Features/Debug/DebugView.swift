import SwiftUI

/// What the TokenManager holds right now, and every request made.
struct DebugView: View {
    let app: AppCoordinator

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text(app.tokens.refreshToken.map { "\($0.prefix(12))…" } ?? "none").font(.caption.monospaced())
                    Button("Refresh now") {
                        Task { try? await app.tokens.refresh(for: app.currentService?.resource ?? LabConfig.accountResource) }
                    }
                } header: {
                    Text("Refresh token (Keychain)")
                } footer: {
                    Text("The whole single sign-on session. Rotates on every refresh: watch it change.")
                }
                Section {
                    ForEach(app.tokens.accessTokens.sorted(by: { $0.key < $1.key }), id: \.key) { resource, token in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(resource.replacingOccurrences(of: "https://", with: "")).font(.caption.bold())
                            Text("\(token.value.prefix(12))…  [\(token.scope)]").font(.caption.monospaced())
                            Text(token.expiresAt, style: .relative).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    Button("Expire all access tokens") { app.tokens.expireAccessTokens() }
                } header: {
                    Text("Access tokens (memory only), one per resource")
                } footer: {
                    Text(app.tokens.lastEvent)
                }
                Section {
                    ForEach(app.log.entries) { entry in
                        DisclosureGroup {
                            Text(entry.response).font(.caption2.monospaced()).textSelection(.enabled)
                        } label: {
                            VStack(alignment: .leading) {
                                Text("\(entry.status)").font(.caption.bold()).foregroundStyle((200..<300).contains(entry.status) ? .green : .orange)
                                Text(entry.request).font(.caption2.monospaced())
                            }
                        }
                    }
                } header: {
                    HStack {
                        Text("Requests")
                        Spacer()
                        Button("Clear") { app.log.clear() }.font(.caption)
                    }
                }
            }
            .navigationTitle("Tokens")
        }
    }
}
