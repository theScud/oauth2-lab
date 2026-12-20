import SwiftUI

@main
struct OAuthLabAccountsApp: App {
    @State private var app = AppCoordinator()

    var body: some Scene {
        WindowGroup {
            RootView(app: app)
                .task { await app.launch() }
        }
    }
}

struct RootView: View {
    let app: AppCoordinator

    var body: some View {
        switch app.phase {
        case .loading:
            ProgressView("Waking up the lab servers…")
        case let .failed(message):
            ContentUnavailableView {
                Label("Can't reach the lab", systemImage: "wifi.exclamationmark")
            } description: {
                Text(message)
            } actions: {
                Button("Try again") { Task { await app.launch() } }
            }
        case let .signedOut(auth):
            WelcomeView(app: app, auth: auth)
        case .signedIn:
            MainTabView(app: app)
        }
    }
}

struct MainTabView: View {
    let app: AppCoordinator

    var body: some View {
        TabView {
            HomeView(app: app)
                .tabItem { Label("Notes", systemImage: "note.text") }
            AccountView(app: app)
                .tabItem { Label("Account", systemImage: "person.crop.circle") }
            DebugView(app: app)
                .tabItem { Label("Tokens", systemImage: "key") }
        }
    }
}
