import ProjectDescription

// Passkeys (the Passkey tab) need your Apple Developer team, because the app must
// carry the Associated Domains entitlement, and iOS checks the domain lists
// "<team>.com.oauthlab.demo". Generate with:   TUIST_TEAM_ID=ABCDE12345 tuist generate
// Without it the app still builds and the PKCE and DPoP tabs work; the passkey sheet won't.
let teamID = Environment.teamId.getString(default: "")
let passkeyDomain = "oauth2-lab-2d8c6b-as.onrender.com"

let project = Project(
    name: "OAuthLabPKCE",
    targets: [
        .target(
            name: "OAuthLabPKCE",
            destinations: .iOS,
            product: .app,
            bundleId: "com.oauthlab.demo",
            deploymentTargets: .iOS("17.4"),
            infoPlist: .extendingDefault(with: [
                "UILaunchScreen": [:],
                "CFBundleDisplayName": "OAuth Lab",
                // The lab servers are plain http://localhost. ATS allows that only with this key.
                "NSAppTransportSecurity": ["NSAllowsLocalNetworking": true],
                // Note: no CFBundleURLTypes. ASWebAuthenticationSession catches our callback
                // scheme itself, so the app doesn't register it system-wide (where another
                // app could register it too — the very attack PKCE defends against).
            ]),
            sources: ["Sources/**"],
            entitlements: .dictionary([
                // "This app may use passkeys for this domain", if the domain agrees
                // (its /.well-known/apple-app-site-association lists this app).
                "com.apple.developer.associated-domains": ["webcredentials:\(passkeyDomain)"],
            ]),
            settings: .settings(base: teamID.isEmpty ? [:] : ["DEVELOPMENT_TEAM": .string(teamID)])
        ),
    ]
)
