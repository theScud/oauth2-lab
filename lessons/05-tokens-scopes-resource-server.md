# 05 · Tokens, scopes & the resource server

## Bearer tokens

```
GET /api/notes HTTP/1.1
Authorization: Bearer 9Gk2...x7Q
```

RFC 6750. A **bearer** token works like cash: whoever holds it can spend it, no further
proof needed. Consequences:

- Only send it over HTTPS.
- Only in the `Authorization` header. **Never** in a URL query string (logs, history, Referer).
- Keep it short-lived (lesson 06).
- Don't send it to any server except the one it's meant for.

(DPoP and mTLS-bound tokens fix "whoever holds it" by tying the token to a key; lesson 08.)

## How does the RS know a token is valid?

Two designs:

| | **Opaque token + introspection** (this lab) | **Self-contained JWT** (RFC 9068) |
|---|---|---|
| Token looks like | random string `9Gk2...` | `eyJhbGciOi...` signed JSON: `sub`, `scope`, `exp`, `aud`, `iss` |
| RS validates by | calling the AS: `POST /introspect` (RFC 7662) | checking the signature with the AS's public key, locally |
| Cost per request | a network call (cache it briefly) | CPU only |
| Revocation | instant: AS says `active: false` | not until `exp`, unless you add a deny-list |
| Data leaks | none: meaningless to anyone but the AS | anyone holding it can decode the claims |

Large systems often use JWTs for speed and keep them short-lived; or introspect, with a cache.

Look at `introspect()` in `src/auth-server.js`. Note it returns just `{active: false}` for
bad tokens. It never explains *why*, so it can't be used to probe tokens. And the RS must
**authenticate** to call it (`notes-api` / `notes-api-secret`), so random callers can't
check tokens either.

## Scopes: requested → granted → enforced

1. **Client requests** scopes in the authorization request.
2. **AS limits** them to what the client is registered for, and the **user approves**.
   The AS may grant fewer than requested; the token response's `scope` says what was
   actually granted. Clients must read it, not assume.
3. **RS enforces** them on every request: `requireToken(req, res, 'notes:read')`.

Scopes describe what the *app* may do on the user's behalf. They are not the user's own
permissions: an RS must still check that *this user* may access *this record* (notice the
RS only ever returns notes for `token.sub`).

## Status codes: 401 vs 403

| Situation | Status | `WWW-Authenticate` | Client should |
|-----------|--------|--------------------|---------------|
| No token | 401 | `Bearer realm="notes-api"` | start the OAuth flow |
| Invalid / expired / revoked token | 401 | `... error="invalid_token"` | refresh the token, or log in again |
| Valid token, missing scope | 403 | `... error="insufficient_scope", scope="notes:write"` | ask the user for more scope |

The `WWW-Authenticate` header is machine-readable: a good client uses it to decide what to do.

## Code tour

- `src/resource-server.js` `requireToken()`: parse header → introspect → check scope.
- `src/resource-server.js` routes: how `sub` is used to pick *whose* data.
- `src/auth-server.js` `introspect()`.

## Hands-on

Log in at http://localhost:8080 with **only** `profile` checked. Copy the access token from
the app's page into a shell variable:

```bash
TOKEN=paste-it-here

curl -si http://localhost:9001/api/profile -H "Authorization: Bearer $TOKEN"     # 200
curl -si http://localhost:9001/api/notes   -H "Authorization: Bearer $TOKEN"     # 403 insufficient_scope
curl -si http://localhost:9001/api/notes                                         # 401, no token
curl -si http://localhost:9001/api/notes   -H "Authorization: Bearer nonsense"   # 401 invalid_token

# What the RS sees when it asks about your token:
curl -s -u notes-api:notes-api-secret http://localhost:9000/introspect -d token=$TOKEN

# Can just anyone introspect?
curl -si http://localhost:9000/introspect -d token=$TOKEN | head -1
```

Now in the app: log out, log in with `profile`, `notes:read`, `notes:write`, and add a
note with the **POST /api/notes** form.

Finally, log in as `bob` in a private window, copy *his* token, and try to read alice's
notes with it. You can't: there's no endpoint that takes a user id, the RS uses `sub`.

## Exercises

1. **Introspection cache.** Every API call costs an extra request to the AS (watch the
   `[AS] introspect` lines). Add a `Map` cache in `resource-server.js`'s `introspect()`
   keyed by token, valid for 10 seconds and never past the token's `exp`. Then: log in,
   call the API, log out (revoke), and call the API again with the old token via curl
   within 10 s. What trade-off did you just make?
2. **New scope end to end.** Add `notes:delete` and a `DELETE /api/notes/:index`
   endpoint. You'll touch: `SCOPE_DESCRIPTIONS` and the client registry (AS), the route
   (RS), and a checkbox/button (client). Add a test.
3. **Audience.** Imagine a second API, a calendar API on `:9002`, trusting the same AS.
   A token issued for the Notes API is presented to the calendar API. With today's code,
   would it be accepted? Read about the `aud` claim and Resource Indicators (RFC 8707),
   then add an `audience` to tokens and make the RS reject tokens not meant for it.
4. **(Stretch) JWT access tokens.** Make `issueTokens()` produce an HS256-signed JWT with
   `node:crypto` `createHmac`, shared secret between AS and RS, and validate it locally in
   the RS instead of introspecting. Then revoke a token and observe the problem from the table above.

## Check yourself

<details><summary>1. Why must access tokens never go in the URL?</summary>

URLs are logged by servers and proxies, saved in history and leaked via the Referer header.
A bearer token anywhere in a log is a usable credential.
</details>

<details><summary>2. A request with a valid token lacks the needed scope. 401 or 403?</summary>

403 with `error="insufficient_scope"`. The token is fine; it just doesn't permit this.
</details>

<details><summary>3. Main downside of JWT access tokens vs introspection?</summary>

They can't be revoked before they expire without extra infrastructure, and their contents
are readable by anyone holding them.
</details>

<details><summary>4. The token has scope `notes:read`. Does that let the client read *any* user's notes?</summary>

No. Scope limits what the app may do for the user (`sub`); the RS must still restrict data
to what that user may access.
</details>

Next: [06 · Refresh tokens](06-refresh-tokens.md)
