package com.oauthlab.accounts.auth

import com.oauthlab.accounts.core.HttpClient
import com.oauthlab.accounts.core.LabError
import org.json.JSONObject

/**
 * Calls to protected APIs (the notes services and the account API): attach the
 * token for the right resource, and on a 401 get a new one and retry once.
 */
class ApiClient(private val http: HttpClient, private val tokens: TokenManager) {
    suspend fun call(method: String, url: String, resource: String, form: List<Pair<String, String>>? = null): JSONObject {
        var response = http.send(method, url, form, tokens.token(resource), useDPoP = true)
        if (response.status == 401) {
            tokens.invalidate(resource)
            response = http.send(method, url, form, tokens.token(resource), useDPoP = true)
        }
        if (response.status !in 200..299) throw LabError.from(response.status, response.json)
        return response.json
    }
}
