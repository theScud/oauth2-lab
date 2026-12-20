package com.oauthlab.accounts

/**
 * Where the lab servers are, and who this app is to them.
 *
 * No client secret: this is a public client. What it has instead is being a
 * FIRST-PARTY app (`firstParty: true` at the AS), which is what allows native
 * sign-in screens instead of a browser (lessons 10 and 11).
 */
object LabConfig {
    /**
     * true  = the servers on Render.
     * false = `npm start` on your computer, reached through `adb reverse tcp:9000 tcp:9000`
     *         and `adb reverse tcp:9001 tcp:9001`.
     */
    const val USE_HOSTED_SERVERS = true

    val AUTH_SERVER = if (USE_HOSTED_SERVERS) "https://oauth2-lab-2d8c6b-as.onrender.com" else "http://localhost:9000"

    const val CLIENT_ID = "lab-auth-app"

    /** Each access token only gets the part that fits its resource. */
    const val SCOPE = "profile notes:read notes:write account"

    /** The AS's own account API is a resource like any service (RFC 8707). */
    val ACCOUNT_RESOURCE = "$AUTH_SERVER/account"
}
