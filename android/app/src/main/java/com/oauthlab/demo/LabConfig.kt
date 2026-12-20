package com.oauthlab.demo

/**
 * Everything this app knows about the OAuth Lab servers.
 *
 * Notice what is NOT here: a client secret. This app is a public client: anything in
 * an APK can be pulled out of it. PKCE protects the flow instead.
 */
object LabConfig {
    /**
     * true  = the servers deployed on Render.
     * false = `npm start` on your computer. Also run `adb reverse tcp:9000 tcp:9000` and
     *         `adb reverse tcp:9001 tcp:9001`, so "localhost" on the emulator reaches your computer.
     */
    const val USE_HOSTED_SERVERS = true

    private const val HOSTED_AS = "https://oauth2-lab-2d8c6b-as.onrender.com"
    private const val HOSTED_RS = "https://oauth2-lab-2d8c6b-rs.onrender.com"

    val authServer = if (USE_HOSTED_SERVERS) HOSTED_AS else "http://localhost:9000"
    val resourceServer = if (USE_HOSTED_SERVERS) HOSTED_RS else "http://localhost:9001"

    val authorizationEndpoint = "$authServer/authorize"
    val tokenEndpoint = "$authServer/token"

    const val CLIENT_ID = "demo-public-app"

    /** Private-use URI scheme (RFC 8252 §7.1), registered in AndroidManifest.xml and at the AS. */
    const val CALLBACK_SCHEME = "com.oauthlab.demo"
    const val REDIRECT_URI = "com.oauthlab.demo:/callback"

    const val SCOPE = "profile notes:read"

    // Passkey tab: passkeys need a real HTTPS domain whose /.well-known/assetlinks.json
    // lists this app, so this tab always uses the hosted servers.
    const val PASSKEY_AUTH_SERVER = HOSTED_AS
    const val PASSKEY_RESOURCE_SERVER = HOSTED_RS
}
