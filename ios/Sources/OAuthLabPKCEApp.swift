import SwiftUI

@main
struct OAuthLabPKCEApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                PKCEView()
                    .tabItem { Label("PKCE", systemImage: "key") }
                DPoPView()
                    .tabItem { Label("DPoP", systemImage: "signature") }
                PasskeyView()
                    .tabItem { Label("Passkey", systemImage: "person.badge.key") }
            }
        }
    }
}
