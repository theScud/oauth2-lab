import SwiftUI

/// Signed-out root: pick a service, then sign in or create an account.
struct WelcomeView: View {
    @Bindable var app: AppCoordinator
    @Bindable var auth: AuthCoordinator

    var body: some View {
        NavigationStack(path: $auth.path) {
            Form {
                Section {
                    Picker("Service", selection: $app.currentService) {
                        ForEach(app.services) { Text($0.name).tag(Optional($0)) }
                    }
                } footer: {
                    Text("One account and one sign-in for every service. Each keeps its own profile and notes.")
                }
                Section {
                    Button("Sign in") { auth.showSignIn() }
                    Button("Create an account") { auth.showRegister() }
                }
            }
            .navigationTitle("Lab Accounts")
            .navigationDestination(for: AuthCoordinator.Route.self) { route in
                switch route {
                case .identifier: IdentifierView(auth: auth)
                case .methods: MethodsView(auth: auth)
                case .password: PasswordView(auth: auth)
                case let .code(kind): CodeView(auth: auth, kind: kind)
                case .register: RegisterView(auth: auth)
                }
            }
        }
    }
}

private struct ErrorRow: View {
    let message: String?

    var body: some View {
        if let message {
            Text(message).foregroundStyle(.red)
        }
    }
}

struct IdentifierView: View {
    @Bindable var auth: AuthCoordinator

    var body: some View {
        Form {
            Section {
                TextField("Email, phone (+…) or username", text: $auth.identifier)
                    .textContentType(.username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                ErrorRow(message: auth.error)
            } footer: {
                Text("Demo accounts: alice@example.com or +15550100001 (password wonderland), bob@example.com (builder).")
            }
            Button("Continue") { Task { await auth.submitIdentifier() } }
                .disabled(auth.identifier.isEmpty || auth.isWorking)
        }
        .navigationTitle("Sign in")
    }
}

struct MethodsView: View {
    let auth: AuthCoordinator

    var body: some View {
        Form {
            Section {
                ForEach(auth.methods, id: \.self) { method in
                    Button { Task { await auth.choose(method) } } label: {
                        Label(Self.title(method), systemImage: Self.icon(method))
                    }
                }
                ErrorRow(message: auth.error)
            } footer: {
                Text("The server offers what this account supports. For an unknown account it answers the same way, so nobody can test which accounts exist.")
            }
        }
        .disabled(auth.isWorking)
        .navigationTitle(auth.identifier)
    }

    static func title(_ method: String) -> String {
        switch method {
        case "password": "Password"
        case "email_otp": "Email me a code"
        case "sms_otp": "Text me a code"
        default: method
        }
    }

    static func icon(_ method: String) -> String {
        switch method {
        case "password": "key"
        case "email_otp": "envelope"
        case "sms_otp": "message"
        default: "questionmark"
        }
    }
}

struct PasswordView: View {
    let auth: AuthCoordinator
    @State private var password = ""

    var body: some View {
        Form {
            Section {
                SecureField("Password", text: $password)
                    .textContentType(.password)
                ErrorRow(message: auth.error)
            }
            Button("Sign in") { Task { await auth.submitPassword(password) } }
                .disabled(password.isEmpty || auth.isWorking)
        }
        .navigationTitle("Password")
    }
}

/// Entering a 6-digit code: from an email, an SMS, or an authenticator app.
struct CodeView: View {
    let auth: AuthCoordinator
    let kind: AuthCoordinator.CodeKind
    @State private var code = ""
    @State private var inbox: [OutboxMessage]?

    var body: some View {
        Form {
            Section {
                Text(kind == .totp ? "Open your authenticator app and enter the 6-digit code for OAuth Lab." : auth.step?.message ?? "")
                TextField("123456", text: $code)
                    .keyboardType(.numberPad)
                    .textContentType(.oneTimeCode) // iOS offers codes from Messages and Mail here
                    .font(.title2.monospacedDigit())
                ErrorRow(message: auth.error)
            }
            Section {
                Button(kind == .verify ? "Verify" : "Continue") { Task { await auth.submitCode(code, kind: kind) } }
                    .disabled(code.count != 6 || auth.isWorking)
                if kind != .totp {
                    Button("Send a new code") { Task { await auth.resendCode(kind: kind) } }
                        .disabled(auth.isWorking)
                }
            }
            if kind != .totp {
                Section {
                    Button("Check the dev inbox") { Task { inbox = await auth.outbox() } }
                    ForEach(inbox ?? []) { message in
                        Button {
                            if let found = message.code { code = found }
                        } label: {
                            VStack(alignment: .leading) {
                                Text("\(message.channel.uppercased()) to \(message.to ?? "nobody")").font(.caption.bold())
                                Text(message.text).font(.caption)
                            }
                        }
                    }
                } header: {
                    Text("Dev inbox")
                } footer: {
                    Text("The lab doesn't really send emails or texts: it files them under this sign-in attempt. Tap a message to use its code.")
                }
            }
        }
        .navigationTitle(Self.title(kind))
    }

    static func title(_ kind: AuthCoordinator.CodeKind) -> String {
        switch kind {
        case .email: "Email code"
        case .sms: "SMS code"
        case .totp: "Authenticator"
        case .verify: "Verify"
        }
    }
}

struct RegisterView: View {
    let auth: AuthCoordinator
    @State private var name = ""
    @State private var usePhone = false
    @State private var contact = ""
    @State private var password = ""

    var body: some View {
        Form {
            Section("You") {
                TextField("Name", text: $name)
                    .textContentType(.name)
            }
            Section {
                Picker("Verify with", selection: $usePhone) {
                    Text("Email").tag(false)
                    Text("Phone").tag(true)
                }
                .pickerStyle(.segmented)
                TextField(usePhone ? "+4915112345678" : "you@example.com", text: $contact)
                    .keyboardType(usePhone ? .phonePad : .emailAddress)
                    .textContentType(usePhone ? .telephoneNumber : .emailAddress)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } footer: {
                Text("We'll send a code to prove it's yours. The account only exists once you enter it. Don't use a real address: on the hosted lab, codes appear in the dev inbox.")
            }
            Section {
                SecureField("Password (optional, 8+ characters)", text: $password)
                    .textContentType(.newPassword)
            } footer: {
                Text("Leave it empty for a passwordless account: you'll sign in with codes.")
            }
            ErrorRow(message: auth.error)
            Button("Create account") { Task { await auth.register(name: name, identifier: contact, password: password) } }
                .disabled(name.isEmpty || contact.isEmpty || auth.isWorking)
        }
        .navigationTitle("Create account")
    }
}
