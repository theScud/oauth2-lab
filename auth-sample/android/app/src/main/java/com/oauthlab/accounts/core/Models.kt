package com.oauthlab.accounts.core

import org.json.JSONObject

/** One service the single login gives access to. `resource` is its RFC 8707 resource indicator. */
data class LabService(val id: String, val name: String, val resource: String) {
    val profileUrl get() = "$resource/api/profile"
    val notesUrl get() = "$resource/api/notes"
}

data class TokenResponse(val accessToken: String, val expiresIn: Int, val scope: String, val refreshToken: String?) {
    companion object {
        fun from(json: JSONObject) = TokenResponse(
            accessToken = json.getString("access_token"),
            expiresIn = json.getInt("expires_in"),
            scope = json.optString("scope"),
            refreshToken = json.optString("refresh_token").ifEmpty { null },
        )
    }
}

data class Account(
    val sub: String,
    val name: String,
    val email: String?,
    val emailVerified: Boolean,
    val phone: String?,
    val phoneVerified: Boolean,
    val hasPassword: Boolean,
    val totpEnabled: Boolean,
) {
    companion object {
        fun from(json: JSONObject) = Account(
            sub = json.getString("sub"),
            name = json.getString("name"),
            email = json.optString("email").takeUnless { json.isNull("email") || it.isEmpty() },
            emailVerified = json.optBoolean("email_verified"),
            phone = json.optString("phone").takeUnless { json.isNull("phone") || it.isEmpty() },
            phoneVerified = json.optBoolean("phone_verified"),
            hasPassword = json.optBoolean("has_password"),
            totpEnabled = json.optBoolean("totp_enabled"),
        )
    }
}

data class Profile(val serviceName: String, val sub: String, val displayName: String, val bio: String) {
    companion object {
        fun from(json: JSONObject) = Profile(json.getString("service_name"), json.getString("sub"), json.getString("display_name"), json.optString("bio"))
    }
}

data class OutboxMessage(val channel: String, val to: String?, val text: String) {
    /** The 6-digit code in the message, if any. */
    val code: String? get() = Regex("""\b(\d{6})\b""").find(text)?.groupValues?.get(1)
}

/** An OAuth-style error response: { "error": "...", "error_description": "..." }. */
class LabError(val code: String, message: String, val attemptsLeft: Int? = null, val status: Int = 0) : Exception(message) {
    val display: String get() = attemptsLeft?.let { "$message ($it attempts left)" } ?: message.orEmpty()

    companion object {
        fun from(status: Int, json: JSONObject) = LabError(
            code = json.optString("error").ifEmpty { "http_$status" },
            message = json.optString("error_description").ifEmpty { "The server responded $status" },
            attemptsLeft = if (json.has("attempts_left")) json.getInt("attempts_left") else null,
            status = status,
        )

        fun signedOut() = LabError("signed_out", "Your session has ended. Sign in again.")
    }
}

/** What /authorize-challenge and /register answer. */
sealed interface ChallengeResult {
    /** Done: redeem this at /token with the PKCE verifier. */
    data class AuthorizationCode(val code: String) : ChallengeResult

    /** "insufficient_authorization": the AS wants another step. */
    data class NeedMore(val step: ChallengeStep) : ChallengeResult

    data class Failed(val error: LabError) : ChallengeResult
}

data class ChallengeStep(
    val authSession: String,
    val message: String,
    /** Choices for the next step, e.g. [password, email_otp] or [totp]. */
    val methods: List<String>,
    /** Set when a code was just sent: email_otp, sms_otp or verify. */
    val method: String?,
    val sentTo: String?,
)
