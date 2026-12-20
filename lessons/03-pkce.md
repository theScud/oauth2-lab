# 03 · PKCE (Proof Key for Code Exchange)

RFC 7636, pronounced "pixy". Originally for mobile apps; now required for **all** clients
by OAuth 2.1 and the OAuth Security BCP (RFC 9700).

## The attack: authorization code interception

A mobile app registers a redirect like `myapp://callback`. A malicious app on the same
phone can register the **same** scheme. When the AS redirects with `?code=...`, the
operating system might hand the code to the attacker's app.

The mobile app is a **public client**: it has no secret (it would be extractable). So the
attacker can redeem the stolen code exactly as the real app would. Game over.

Codes leak in other ways too: proxy logs, browser history, `Referer` headers, malicious
browser extensions.

## The fix: prove you started the flow

```
 Client                                           AS
   │ code_verifier  = 43-128 random chars (kept secret)
   │ code_challenge = BASE64URL(SHA256(code_verifier))
   │
   │── /authorize ... code_challenge, code_challenge_method=S256 ─▶│ stores challenge with the code
   │◀──────────────────────── code ────────────────────────────────│
   │── /token  code + code_verifier ──────────────────────────────▶│ SHA256(verifier) == challenge ?
```

The challenge goes through the leaky front channel. That's fine: SHA-256 is one-way, so
seeing the challenge doesn't reveal the verifier. The verifier only ever travels on the
back channel. **An attacker who steals the code doesn't have the verifier.**

Why `S256` and not `plain` (verifier = challenge)? With `plain`, an attacker who can read
the authorization *request* sees the verifier itself. The lab only accepts `S256`.

PKCE also helps confidential clients: it protects against stolen codes being injected into
the legitimate client's session (lesson 04).

## Code tour

- `src/client.js` `login()`: makes `codeVerifier`, stores it in the session, sends `code_challenge`.
- `src/auth-server.js` `validateAuthorizeRequest()`: requires `code_challenge` and `S256`.
- `src/auth-server.js` `authorizePost()`: stores `codeChallenge` with the code.
- `src/auth-server.js` `grantAuthorizationCode()`: `sha256base64url(p.code_verifier) !== entry.codeChallenge`.
- `src/client.js` `callback()`: sends `code_verifier`.

## Hands-on: do the entire flow by hand

Pretend you're the **public** mobile client `demo-public-app`. Its registered redirect is
`http://localhost:8081/callback`, where nothing is listening. That's fine: we'll read the
code out of the redirect ourselves. Run in a terminal with `npm start` running elsewhere.

```bash
# 1. Make a PKCE pair
VERIFIER=$(node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))")
CHALLENGE=$(node -e "console.log(require('crypto').createHash('sha256').update(process.argv[1]).digest('base64url'))" "$VERIFIER")
echo "verifier=$VERIFIER"; echo "challenge=$CHALLENGE"

# 2. Look at the consent page the browser would see (front channel)
curl -s "http://localhost:9000/authorize?response_type=code&client_id=demo-public-app&redirect_uri=http://localhost:8081/callback&scope=profile&state=s1&code_challenge=$CHALLENGE&code_challenge_method=S256" | grep -o '<h2>.*</h2>'

# 3. "Click Approve" — submit the consent form, and read the Location header
curl -si -X POST http://localhost:9000/authorize \
  -d response_type=code -d client_id=demo-public-app \
  -d redirect_uri=http://localhost:8081/callback -d scope=profile -d state=s1 \
  -d code_challenge=$CHALLENGE -d code_challenge_method=S256 \
  -d username=alice -d password=wonderland -d decision=approve | grep -i '^location'

# 4. Copy the code from the Location header
CODE=paste-it-here

# 5. Exchange it (back channel). No client secret — public client. PKCE is the proof.
curl -s -X POST http://localhost:9000/token \
  -d grant_type=authorization_code -d client_id=demo-public-app \
  -d redirect_uri=http://localhost:8081/callback \
  -d code=$CODE -d code_verifier=$VERIFIER

# 6. Use the access token
curl -s http://localhost:9001/api/profile -H "Authorization: Bearer PASTE_ACCESS_TOKEN"
```

Watch the `[AS]` lines in the `npm start` terminal as you go.

**On iOS:** `ios/` has a SwiftUI app that is this same public client, with buttons for the stolen-code and wrong-verifier attacks. See `ios/README.md`.

## Break it

Repeat steps 3–5 with one change each time and predict the error before running it:

1. In step 5 use a **different** verifier (make a new one). → `invalid_grant`, PKCE failed.
2. Run step 5 **twice** with the same code. → second is `invalid_grant` (single use).
3. In step 3 send `code_challenge_method=plain`. → redirected with `error=invalid_request`.
4. In step 3 omit `code_challenge` entirely. → `invalid_request`.
5. In step 5 change `redirect_uri` to `http://localhost:8080/callback`. → `invalid_grant`.
6. Wait 61 seconds between steps 3 and 5. → expired.
7. In step 5 use `client_id=demo-web-app` (with no secret). → `invalid_client`.

## Exercises

1. **Downgrade attack thought experiment.** Suppose the AS made PKCE optional: verify it
   only if a challenge was sent. An attacker steals a code from a flow that *did* use PKCE.
   Can they redeem it? What if the AS forgot to require a verifier when a challenge exists?
   Find the line in `grantAuthorizationCode()` that prevents this.
2. RFC 7636 says the verifier must be 43–128 characters from `[A-Z a-z 0-9 - . _ ~]`.
   Add that validation to `grantAuthorizationCode()` and a test for it in `test/flow.test.js`.
3. Why does the public client in `test/flow.test.js` not get a refresh token? Find the
   reason in the client registry.

## Check yourself

<details><summary>1. The challenge travels in the URL. Why is that safe?</summary>

SHA-256 is one-way: knowing the challenge doesn't give you the verifier, and the token
endpoint demands the verifier.
</details>

<details><summary>2. What does PKCE replace for a public client?</summary>

The client secret, for the purpose of proving that the party redeeming the code is the
one that requested it. (It does not prove *which app* that is; nothing can for a public client.)
</details>

<details><summary>3. Should a confidential web app with a secret also use PKCE?</summary>

Yes. Current best practice (RFC 9700, OAuth 2.1) requires it for all clients. It also
defends against authorization code injection.
</details>

Next: [04 · state & redirect_uri](04-state-and-redirect-uri.md)
