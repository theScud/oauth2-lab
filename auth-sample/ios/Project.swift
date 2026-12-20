import ProjectDescription

let project = Project(
    name: "OAuthLabAccounts",
    targets: [
        .target(
            name: "OAuthLabAccounts",
            destinations: .iOS,
            product: .app,
            bundleId: "com.oauthlab.accounts",
            deploymentTargets: .iOS("17.4"),
            infoPlist: .extendingDefault(with: [
                "UILaunchScreen": [:],
                "CFBundleDisplayName": "Lab Accounts",
                // Only for LabConfig.useHostedServers = false (npm start on this Mac).
                "NSAppTransportSecurity": ["NSAllowsLocalNetworking": true],
            ]),
            sources: ["Sources/**"]
        ),
    ]
)
