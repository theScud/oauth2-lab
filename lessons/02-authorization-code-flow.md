# 02 · The Authorization Code flow

The flow used whenever a **user** grants an **app** access. Everything else builds on it.

## The sequence

```
 Browser                 Client :8080               AS :9000                RS :9001
    │  click "Log in"        │                          │                       │
    │───────────────────────▶│                          │                       │
    │                        │ (1) make state, PKCE      │                       │
    │◀── 302 to AS /authorize┤                          │                       │
    │                                                   │                       │
    │── GET /authorize?client_id&redirect_uri&scope&state&code_challenge ──────▶│
    │◀────────────── login + consent page ──────────────│ (2)                   │
    │── POST username, password, "Approve" ────────────▶│                       │
    │◀── 302 to redirect_uri?code=XYZ&state=... ────────│                       │
    │                                                   │                       │
    │── GET /callback?code=XYZ&state ─▶│ (3) check state │                       │
    │                        │── POST /token ───────────▶│ (4) back channel     │
    │                        │   code, verifier, secret  │                       │
    │                        │◀── access_token, refresh ─│ (5)                   │
    │                        │── GET /api/notes  Authorization: Bearer ... ────▶│ (6)
    │                        │◀─────────────── notes ───────────────────────────│
```

## Two channels

- **Front channel**: messages carried by the **browser** via redirects (steps 1–3).
  The browser, its history, extensions, proxies and server logs can all see these URLs.
  Treat everything in them as potentially visible to an attacker.
- **Back channel**: direct **server-to-server** HTTPS calls (steps 4–6). The browser never sees them.

That split explains the whole design:

> The AS can't put the access token in the redirect, because the front channel leaks.
> So it sends a **code**: short-lived (60 s here), single-use, bound to the client and the
> redirect URI. The client then exchanges it on the back channel, authenticating itself
> with its secret (and PKCE, lesson 03). Someone who sees the code in a log can't use it.

The old **implicit** flow skipped the code and put the token straight in the URL fragment.
That's why it was removed in OAuth 2.1.

## Walk through it

1. `npm start`, open http://localhost:8080 with the browser devtools **Network** tab open
   ("Preserve log" on).
2. Keep `profile` and `notes:read` checked, click **Log in with OAuth Lab**.
3. You're now on `localhost:9000` (purple). Look at the address bar: every parameter from
   step 1 is in it. Notice the consent screen lists the scopes.
4. Log in as `alice / wonderland`, click **Approve**.
5. Back on the app, read the **Flow log** top to bottom. Each entry maps to a step above.
6. In devtools, find the `302` from `POST /authorize` and its `Location:` header containing
   `code=...&state=...`. You will NOT find the `/token` request: it went server-to-server.
7. Click **GET /api/notes**. Read Step 6 in the log.
8. Open http://localhost:9000/debug. The code is gone (single use). An access token and a
   refresh token exist for `alice` / `demo-web-app`.

## Code tour

Read these functions in this order:

| Step | File | Function |
|------|------|----------|
| 1 | `src/client.js` | `login()` |
| 2 | `src/auth-server.js` | `validateAuthorizeRequest()`, `authorizeGet()`, `renderConsent()`, `authorizePost()` |
| 3 | `src/client.js` | `callback()` |
| 4–5 | `src/client.js` → `src/auth-server.js` | `tokenRequest()` → `token()`, `authenticateClient()`, `grantAuthorizationCode()`, `issueTokens()` |
| 6 | `src/client.js` → `src/resource-server.js` | `apiRequest()` → `requireToken()` |

Questions to answer while reading:
- What does the AS store alongside each authorization code, and which of those fields does it check when the code is redeemed?
- Why does `authorizePost()` call `validateAuthorizeRequest()` again when `authorizeGet()` already did?
- Why does `grantAuthorizationCode()` delete the code *before* running its checks?

## Break it

1. **Deny consent.** Log out, log in again, click **Deny**. The log shows the callback
   arriving with `error=access_denied`. The app gets no code.
2. **Ask for a scope the client isn't allowed.** Check `admin` and log in. The AS never
   shows a login page: it redirects back with `error=invalid_scope`.
3. **Replay the callback.** After a successful login, copy the `/callback?code=...` URL from
   devtools and open it again. The app rejects it (its `state` was already consumed). Even
   if it didn't, the AS would reject the code as already used.
4. **Wrong password.** The AS re-renders the form; nothing is sent to the client.

## Exercises

1. In `src/auth-server.js` change `CODE_TTL` to `5`. Log in but wait 10 s on the consent
   page before approving. Does it fail? Why not? (Hint: when does the clock start?) Now
   make the code expire before the exchange: add a deliberate delay in `callback()`.
   Restore afterwards.
2. Draw the sequence diagram above from memory, labelling which arrows are front channel.
3. Find the `Cache-Control: no-store` header in `src/auth-server.js` and explain why the
   token response must never be cached.

## Check yourself

<details><summary>1. Why not return the access token in the redirect?</summary>

The redirect travels through the browser (front channel): history, logs, Referer headers,
extensions. The code is useless alone: it is single-use, expires fast, and needs the
client's credentials/PKCE verifier to redeem.
</details>

<details><summary>2. What three things is an authorization code bound to?</summary>

The client it was issued to, the redirect URI used in the request, and the PKCE
code_challenge (plus the user and approved scopes it carries).
</details>

<details><summary>3. What does the `state` parameter do here?</summary>

It ties the callback to the login this browser started. Covered in lesson 04.
</details>

Next: [03 · PKCE](03-pkce.md)
