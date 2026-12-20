import ProjectDescription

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
            sources: ["Sources/**"]
        ),
    ]
)
