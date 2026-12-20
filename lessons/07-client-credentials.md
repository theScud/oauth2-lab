# 07 · Client Credentials grant

## No user in the loop

Sometimes no person is involved: a nightly job, a backend service calling another
service, a CI pipeline. The client acts **on its own behalf**, not a user's.

```
POST /token
Authorization: Basic base64(report-bot:report-bot-secret)

grant_type=client_credentials&scope=notes:read
```

That's the whole flow: one back-channel request. No browser, no redirect, no consent, no code,
no PKCE (PKCE protects the redirect, and there isn't one).

Properties:

- **Confidential clients only.** The secret *is* the authorization. A public client can't
  hold one, so it can't use this grant.
- **No refresh token.** The client can always ask again with its credentials.
- **No `sub`.** The token represents the client, not a person. APIs must handle that
  (our RS returns an aggregate report instead of anyone's private notes).
- Scopes come from what the **admin registered** for the client, not from user consent.

## Code tour

- `src/bot.js`: the whole client.
- `src/auth-server.js` `grantClientCredentials()`: no `userId`, `withRefreshToken: false`.
- `src/resource-server.js` `GET /api/notes`: the `token.sub` branch.

## Hands-on

```bash
npm run bot                 # notes:read -> report 200, profile 403
npm run bot notes:write     # ask for a scope report-bot isn't registered for
```

Same thing in curl:

```bash
curl -s -u report-bot:report-bot-secret http://localhost:9000/token \
  -d grant_type=client_credentials -d scope=notes:read
```

Things to try:

```bash
# Wrong secret -> 401 invalid_client
curl -si -u report-bot:nope http://localhost:9000/token -d grant_type=client_credentials | head -1

# The web app is not allowed this grant -> unauthorized_client
curl -s -u demo-web-app:demo-web-app-secret http://localhost:9000/token -d grant_type=client_credentials

# The bot is not allowed the code grant either: try /authorize with client_id=report-bot.
# Which error do you get, and why is it an error page rather than a redirect?
```

## Exercises

1. **Register a new client.** Add `audit-service` with `notes:read` and `client_credentials`.
   Write a test proving it gets a report. Then give it no scopes in the request and check what
   it's granted (see the default in `grantClientCredentials()`).
2. **Token caching.** Bots shouldn't fetch a new token per API call. Make `bot.js` call
   the API five times, fetching a token only when it has none or it expires within 5 s.
   Watch the `[AS]` log to prove it.
3. **Hash client secrets.** The AS stores secrets in plain text. Store a hash instead
   (`scrypt` from `node:crypto`, with a salt) and compare with `timingSafeEqual`. Why is
   this more important for the AS than for the client?
4. **Think about it:** a mobile app's developer puts `report-bot`'s secret in the app to
   "make things easier". What can anyone who downloads the app now do?

## Beyond shared secrets

Shared secrets get copied into config files and leaked. Stronger client authentication:

- **`private_key_jwt`** (RFC 7523): the client signs a short JWT with its private key; the AS holds only the public key.
- **Mutual TLS** (RFC 8705): the client presents a certificate; tokens can be bound to it.
- **Workload identity** in clouds (Kubernetes service accounts, AWS/GCP federation), which issue short-lived credentials so there is no long-lived secret at all.

## Check yourself

<details><summary>1. Why no PKCE in this grant?</summary>

PKCE protects the authorization code as it travels via redirects. There is no code and no
redirect here: one direct authenticated request.
</details>

<details><summary>2. Why can't a single-page app use client_credentials?</summary>

It's a public client: any secret in its JavaScript is visible to every user.
</details>

<details><summary>3. What does the `sub` field look like for a client_credentials token in this lab?</summary>

It's absent (in some systems it's set to the client id). The token represents the client,
so APIs must not treat it as a user.
</details>

Next: [08 · Security checklist & what's next](08-security-and-beyond.md)
