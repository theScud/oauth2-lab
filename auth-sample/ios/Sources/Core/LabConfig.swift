import Foundation

/// Where the lab servers are, and who this app is to them.
///
/// No client secret: this is a public client. What it has instead is being a
/// FIRST-PARTY app (`firstParty: true` at the AS), which is what allows it to sign
/// users in with native screens instead of a browser (lessons 10 and 11).
enum LabConfig {
    /// true  = the servers on Render (works on a real iPhone too).
    /// false = `npm start` on this Mac (simulator only).
    static let useHostedServers = true

    static let authServer = URL(string: useHostedServers
        ? "https://oauth2-lab-2d8c6b-as.onrender.com" : "http://localhost:9000")!

    static let clientID = "lab-auth-app"

    /// Everything the app may ever need. Each access token only gets the part that
    /// fits its service: notes scopes for a notes service, "account" for the account API.
    static let scope = "profile notes:read notes:write account"

    /// The AS's own account API is a resource like any service (RFC 8707).
    static let accountResource = authServer.appending(path: "account").absoluteString
}
