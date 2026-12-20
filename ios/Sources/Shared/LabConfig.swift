import Foundation

/// Everything this app knows about the OAuth Lab servers.
///
/// Notice what is NOT here: a client secret. This app is a *public client*.
/// Anything compiled into an iOS app can be pulled out of the .ipa, so a secret
/// here would be public. PKCE is what protects the flow instead.
enum LabConfig {
    /// true  = the servers deployed on Render (works on a real iPhone too).
    /// false = `npm start` on this Mac (simulator only: on a phone, localhost is the phone).
    static let useHostedServers = true

    private static let authServer = useHostedServers
        ? "https://oauth2-lab-2d8c6b-as.onrender.com" : "http://localhost:9000"
    private static let resourceServer = useHostedServers
        ? "https://oauth2-lab-2d8c6b-rs.onrender.com" : "http://localhost:9001"

    static let authorizationEndpoint = URL(string: "\(authServer)/authorize")!
    static let tokenEndpoint = URL(string: "\(authServer)/token")!
    static let apiBaseURL = URL(string: resourceServer)!

    static let clientID = "demo-public-app"

    /// Private-use URI scheme in reverse-DNS form, as RFC 8252 §7.1 recommends.
    /// It must be registered for `demo-public-app` at the authorization server.
    static let callbackScheme = "com.oauthlab.demo"
    static let redirectURI = "com.oauthlab.demo:/callback"

    static let scope = "profile notes:read"

    // MARK: Passkey tab

    /// Passkeys only work with a real HTTPS domain that lists this app in its
    /// /.well-known/apple-app-site-association, so this tab always uses the hosted
    /// servers, whatever `useHostedServers` says.
    static let passkeyAuthServer = URL(string: "https://oauth2-lab-2d8c6b-as.onrender.com")!
    static let passkeyResourceServer = URL(string: "https://oauth2-lab-2d8c6b-rs.onrender.com")!

    /// The passkey's "relying party": the domain it belongs to. Must also appear in
    /// the app's entitlement as webcredentials:<domain> (see Project.swift).
    static let relyingPartyID = passkeyAuthServer.host()!
}
