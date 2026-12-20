import CoreImage.CIFilterBuiltins
import Observation
import SwiftUI

/// The AS's account API: contacts and the authenticator app. Uses a token for
/// the account resource, which no notes service would accept, and vice versa.
@MainActor
@Observable
final class AccountStore {
    private(set) var account: Account?
    var error: String?
    private let app: AppCoordinator
    private var resource: String { LabConfig.accountResource }

    init(app: AppCoordinator) {
        self.app = app
    }

    private func url(_ path: String) -> URL { LabConfig.authServer.appending(path: path) }

    func load() async {
        do {
            account = try await app.api.get(url("account"), resource: resource, as: Account.self)
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    // Contacts: send a code to the new address, then verify it.
    struct Verification: Decodable { let verificationId: String; let sentTo: String }

    func addContact(_ value: String) async throws -> Verification {
        try await app.api.send("POST", url("account/contact"), form: [("value", value)], resource: resource, as: Verification.self)
    }

    func verifyContact(_ verification: Verification, code: String) async throws {
        account = try await app.api.send("POST", url("account/contact/verify"),
                                         form: [("verification_id", verification.verificationId), ("code", code)],
                                         resource: resource, as: Account.self)
    }

    func outbox(_ verification: Verification) async -> [OutboxMessage] {
        (try? await app.auth.outbox(ref: verification.verificationId)) ?? []
    }

    // Authenticator app (TOTP, RFC 6238).
    struct TOTPSetup: Decodable { let secret: String; let otpauthUri: String }

    func setUpTOTP() async throws -> TOTPSetup {
        try await app.api.send("POST", url("account/totp/setup"), form: [], resource: resource, as: TOTPSetup.self)
    }

    func confirmTOTP(_ code: String, disable: Bool = false) async throws {
        account = try await app.api.send("POST", url(disable ? "account/totp/disable" : "account/totp/confirm"),
                                         form: [("code", code)], resource: resource, as: Account.self)
    }
}

struct AccountView: View {
    let app: AppCoordinator
    @State private var store: AccountStore
    @State private var contactSheet: String? // "email" or "phone"
    @State private var totpSheet = false

    init(app: AppCoordinator) {
        self.app = app
        _store = State(initialValue: AccountStore(app: app))
    }

    var body: some View {
        NavigationStack {
            List {
                if let error = store.error { Text(error).foregroundStyle(.red) }
                if let account = store.account {
                    Section("Account") {
                        LabeledContent("Name", value: account.name)
                        LabeledContent("Account id (sub)", value: account.sub)
                        LabeledContent("Password", value: account.hasPassword ? "Set" : "None (passwordless)")
                    }
                    Section {
                        contactRow("Email", value: account.email, verified: account.emailVerified, kind: "email")
                        contactRow("Phone", value: account.phone, verified: account.phoneVerified, kind: "phone")
                    } header: {
                        Text("Sign-in addresses")
                    } footer: {
                        Text("Verified addresses can receive sign-in codes.")
                    }
                    Section {
                        LabeledContent("Authenticator app", value: account.totpEnabled ? "On" : "Off")
                        Button(account.totpEnabled ? "Turn off…" : "Set up…") { totpSheet = true }
                    } footer: {
                        Text("When on, every sign-in with a password or a code also asks for the authenticator's code: a second factor.")
                    }
                }
                Section {
                    Button("Sign out", role: .destructive) { Task { await app.signOut() } }
                } footer: {
                    Text("Revokes the refresh token at the server, which ends the session for every service, and deletes it from the Keychain.")
                }
            }
            .navigationTitle("Account")
            .task { await store.load() }
            .refreshable { await store.load() }
            .sheet(item: $contactSheet) { kind in ContactSheet(store: store, kind: kind) }
            .sheet(isPresented: $totpSheet) { TOTPSheet(store: store, enabled: store.account?.totpEnabled ?? false) }
        }
    }

    private func contactRow(_ title: String, value: String?, verified: Bool, kind: String) -> some View {
        HStack {
            VStack(alignment: .leading) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Text(value ?? "Not set")
            }
            Spacer()
            if value != nil {
                Image(systemName: verified ? "checkmark.seal.fill" : "exclamationmark.triangle")
                    .foregroundStyle(verified ? .green : .orange)
            }
            Button(value == nil ? "Add" : "Change") { contactSheet = kind }
                .buttonStyle(.borderless)
        }
    }
}

extension String: @retroactive Identifiable {
    public var id: String { self }
}

/// Add or change an email/phone: send a code, enter it.
private struct ContactSheet: View {
    let store: AccountStore
    let kind: String
    @State private var value = ""
    @State private var code = ""
    @State private var verification: AccountStore.Verification?
    @State private var inbox: [OutboxMessage] = []
    @State private var error: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                if let verification {
                    Section("Code sent to \(verification.sentTo)") {
                        TextField("123456", text: $code).keyboardType(.numberPad).textContentType(.oneTimeCode)
                        Button("Verify") {
                            Task {
                                do {
                                    try await store.verifyContact(verification, code: code)
                                    dismiss()
                                } catch { self.error = error.localizedDescription }
                            }
                        }
                        .disabled(code.count != 6)
                    }
                    Section("Dev inbox") {
                        Button("Check") { Task { inbox = await store.outbox(verification) } }
                        ForEach(inbox) { message in
                            Button(message.text) { if let found = message.code { code = found } }.font(.caption)
                        }
                    }
                } else {
                    TextField(kind == "email" ? "you@example.com" : "+4915112345678", text: $value)
                        .keyboardType(kind == "email" ? .emailAddress : .phonePad)
                        .textInputAutocapitalization(.never)
                    Button("Send code") {
                        Task {
                            do { verification = try await store.addContact(value) } catch { self.error = error.localizedDescription }
                        }
                    }
                    .disabled(value.isEmpty)
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle(kind == "email" ? "Email address" : "Phone number")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }
}

/// Set up (scan + confirm) or turn off the authenticator.
private struct TOTPSheet: View {
    let store: AccountStore
    let enabled: Bool
    @State private var setup: AccountStore.TOTPSetup?
    @State private var code = ""
    @State private var error: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                if !enabled, let setup {
                    Section {
                        if let image = qrCode(setup.otpauthUri) {
                            Image(uiImage: image).interpolation(.none).resizable().scaledToFit().frame(maxHeight: 220)
                        }
                        Text(setup.secret).font(.caption.monospaced()).textSelection(.enabled)
                        if let url = URL(string: setup.otpauthUri) { Link("Open in an authenticator app", destination: url) }
                    } footer: {
                        Text("Scan this with Google Authenticator, 1Password, Authy… on another device, or type the secret in. It's the shared key both sides use to compute the codes.")
                    }
                }
                if enabled || setup != nil {
                    Section(enabled ? "Enter a current code to turn it off" : "Enter the code it shows to finish") {
                        TextField("123456", text: $code).keyboardType(.numberPad).textContentType(.oneTimeCode)
                        Button(enabled ? "Turn off" : "Turn on") {
                            Task {
                                do {
                                    try await store.confirmTOTP(code, disable: enabled)
                                    dismiss()
                                } catch { self.error = error.localizedDescription }
                            }
                        }
                        .disabled(code.count != 6)
                    }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Authenticator app")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .task {
                guard !enabled, setup == nil else { return }
                do { setup = try await store.setUpTOTP() } catch { self.error = error.localizedDescription }
            }
        }
    }

    private func qrCode(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: image)
    }
}
