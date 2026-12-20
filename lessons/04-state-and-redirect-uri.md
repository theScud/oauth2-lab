# 04 · `state` and `redirect_uri`

Two parameters, two classic attacks.

## Part 1: `state` vs CSRF on the callback

### The attack ("login CSRF" / session swapping)

1. Mallory starts a login on the Demo Web App with **her own** account and approves it.
2. She stops before her browser follows the final redirect, and copies
   `http://localhost:8080/callback?code=MALLORYS_CODE`.
3. She gets Alice to load that URL (a link, an `<img>` tag on some page…).
4. Alice's browser hits the callback **with Alice's session cookie**. Without protection,
   the app exchanges the code and Alice's session is now connected to **Mallory's** account.
5. Alice uploads something private ("save my notes") → it lands in Mallory's account.

### The defence

Before redirecting, the client makes a random `state`, stores it in **this browser's**
session, and sends it in the request. The AS echoes it back unchanged. On the callback the
client checks that the returned `state` equals the stored one. Mallory's link carries
Mallory's state (or none), which doesn't match Alice's session, so it's rejected.

`state` must be: unguessable, tied to the user's session, single-use. It can also carry
where to send the user after login (e.g. a key into server-side storage).

> PKCE also blocks this when the AS enforces it: the code was issued for Mallory's
> challenge, and Alice's session holds a different verifier. Use both; `state` also
> protects against error responses being injected.

### Code tour

- `src/client.js` `login()`: `session.state = randomToken(16)`
- `src/client.js` `callback()`: the `state` check runs **first**, before looking at `code` or `error`, and clears `state` after one use.

### Try it

1. Log in normally, then click **Simulate a forged callback** in the Experiments box.
   The log shows `⛔ REJECTED: state mismatch`, and no `/token` request was made.
2. Real version. Play Mallory (logging in as `bob`) from a terminal, with her own session
   cookie jar, and stop just before the callback:
   ```bash
   # Mallory's browser starts a login at the app and is sent to the AS
   AUTH_URL=$(curl -s -c /tmp/mallory.jar -o /dev/null -w '%{redirect_url}' \
     'http://localhost:8080/login?scope=profile&scope=notes:read')
   # Mallory approves as bob; we read the callback URL instead of following it
   curl -s -o /dev/null -w '%{redirect_url}\n' -X POST http://localhost:9000/authorize \
     --data "${AUTH_URL#*\?}&username=bob&password=builder&decision=approve"
   ```
   Paste the printed `http://localhost:8080/callback?code=...&state=...` URL into your
   normal browser window ("Alice", within 60 s). Rejected: the state is Mallory's, not Alice's.
3. **Break the defence**: comment out the `state` check in `callback()` (keep the two
   lines that read and clear `codeVerifier`), restart, and repeat step 2. Did it work? It
   shouldn't have: the code was bound to *Mallory's* PKCE challenge, and Alice's session
   sent a different verifier. Read the `invalid_grant` in the log. That's PKCE acting as
   a second line of defence. To see the raw CSRF, also make `callback()` send
   `code_verifier` from a global "last verifier" variable, as a buggy app might. Restore
   everything afterwards and run `npm test`.

## Part 2: `redirect_uri` validation

### The attack

The authorization code is delivered to `redirect_uri`. If an attacker can make the AS
send it somewhere they control, they get the code:

```
http://localhost:9000/authorize?client_id=demo-web-app
   &redirect_uri=https://evil.example/steal      <-- attacker's site
   &response_type=code&scope=notes:read ...
```

Alice sees the genuine AS and a genuine "Demo Web App wants access" consent screen,
approves, and her code goes to evil.example.

### The defence

1. Clients **register** redirect URIs in advance.
2. The AS compares with **exact string matching**. No prefix match, no wildcards, no
   "same domain". Loose matching has caused real breaches:
   - a prefix check against `https://app.com` also accepts `https://app.com.evil.com/`
     and `https://app.com@evil.com/` (in the second, `app.com` is just a username; the host is `evil.com`).
   - a prefix check against `https://app.com/callback` accepts
     `https://app.com/callback/../redirect?to=https://evil.com`: any open redirect on
     the allowed domain becomes a way to bounce the code out.
3. If `client_id` or `redirect_uri` is invalid, the AS **shows an error page and does not
   redirect**, because it can't trust the destination even to deliver an error.
4. At the token endpoint the AS checks the `redirect_uri` matches the one the code was
   issued for.

### Code tour

- `src/auth-server.js` `validateAuthorizeRequest()`: the comment about **validation order**,
  then `client.redirectUris.includes(p.redirect_uri)`.
- `renderFatal()`: the no-redirect error page.
- `grantAuthorizationCode()`: `entry.redirectUri !== p.redirect_uri`.

### Try it

```bash
# Unregistered redirect: 400 error page, no Location header
curl -si "http://localhost:9000/authorize?response_type=code&client_id=demo-web-app&redirect_uri=https://evil.example/steal&scope=profile&code_challenge=x&code_challenge_method=S256" | head -5

# Registered redirect but bad scope: now the AS DOES redirect, with an error
curl -si "http://localhost:9000/authorize?response_type=code&client_id=demo-web-app&redirect_uri=http://localhost:8080/callback&scope=admin&state=s1&code_challenge=x&code_challenge_method=S256" | grep -i location
```

### Break it

Make two "lazy" changes in `src/auth-server.js` that real servers have shipped:

1. In the `demo-web-app` registration, register the bare origin: `redirectUris: [CLIENT_URL]`.
2. In `validateAuthorizeRequest()`, use a prefix match:
   ```js
   if (!client.redirectUris.some((uri) => p.redirect_uri?.startsWith(uri))) {
   ```

Restart, then build an authorization URL with
`redirect_uri=http://localhost:8080.evil.example/steal` (copy the code_challenge from any
earlier request). Open it, log in, approve. Look at the address bar: the browser is trying
to deliver Alice's **code** to `localhost:8080.evil.example`, a host an attacker could own.
Try `http://localhost:8080@evil.example/steal` too, and work out what the host is.

Restore both changes and run `npm test`.

## Exercises

1. Move the `response_type` check in `validateAuthorizeRequest()` *above* the
   redirect URI check. What can an attacker now learn or do? Put it back.
2. The consent page carries the request in hidden form fields. Why is it critical that
   `authorizePost()` re-validates `redirect_uri` rather than trusting the hidden field?
   Try: save the consent page HTML, edit the hidden `redirect_uri`, submit it.
3. Make the client store `state` with a creation time and reject callbacks older than
   10 minutes.

## Check yourself

<details><summary>1. Where must `state` be stored on the client, and why there?</summary>

In something bound to the user's browser session (server-side session keyed by an HttpOnly
cookie here). That's what lets the client tell "a login this browser started" from one
somebody else started.
</details>

<details><summary>2. Why can't the AS redirect with `error=invalid_request` when the redirect_uri is unregistered?</summary>

It doesn't know the URI belongs to the client. Redirecting would make the AS an open
redirector and could leak information to an attacker's site.
</details>

<details><summary>3. Why check redirect_uri again at the token endpoint?</summary>

It binds the code to the exact redirect it was delivered to, so a code obtained via one
redirect can't be redeemed claiming another.
</details>

Next: [05 · Tokens, scopes & the resource server](05-tokens-scopes-resource-server.md)
