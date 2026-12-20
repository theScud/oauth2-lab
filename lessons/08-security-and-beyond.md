# 08 · Security checklist & what's next

## The checklist (RFC 9700, OAuth 2.0 Security Best Current Practice)

For each line, find where the lab does it, or note that it doesn't.

### Authorization server
- [ ] Exact redirect URI matching; error page (no redirect) for bad client/redirect → `validateAuthorizeRequest()`
- [ ] PKCE required, `S256` only → `validateAuthorizeRequest()`, `grantAuthorizationCode()`
- [ ] Codes: short-lived, single-use, bound to client + redirect URI → `grantAuthorizationCode()`
- [ ] Revoke tokens issued from a code that's used twice → *lesson 06 exercise*
- [ ] Refresh tokens rotated or sender-constrained; reuse detection → rotation yes, detection *exercise*
- [ ] No implicit grant, no password grant → only three grants are implemented
- [ ] Client secrets compared in constant time → `safeEqual()`
- [ ] Client secrets stored hashed → **no** (*lesson 07 exercise*)
- [ ] `Cache-Control: no-store` on token responses → `issueTokens()`
- [ ] Consent page protected from clickjacking (`Content-Security-Policy: frame-ancestors 'none'`) → **no**
- [ ] Consent form protected by CSRF token → **no**. The lab's AS has no login session, so
      the password is the defence; a real AS with "remember me" sessions needs it
- [ ] Only HTTPS, except localhost → **no** (lab runs on localhost)

### Client
- [ ] `state` (or PKCE) tied to the user's session; checked first on callback → `callback()`
- [ ] Tokens stored server-side, not in browser storage → `sessions` in `client.js`
- [ ] Reads the granted `scope` from the token response rather than assuming → partly: displayed, not used
- [ ] Session cookie `HttpOnly`, `SameSite`, and `Secure` under HTTPS → first two
- [ ] Revokes tokens at logout → `logout()`

### Resource server
- [ ] Tokens only from the `Authorization` header → `requireToken()`
- [ ] Validates token AND scope AND audience → no audience (*lesson 05 exercise*)
- [ ] Correct 401/403 with `WWW-Authenticate` → `requireToken()`
- [ ] Authorizes the *data*, not just the scope (user can only see their own notes) → routes use `sub`

Exercise: fix the two consent-page "no"s. Add `Content-Security-Policy: frame-ancestors 'none'`
to `renderConsent()`, then test by putting the consent URL in an `<iframe>` in a local HTML
file before and after.

## OAuth 2.1 in one table

OAuth 2.1 (draft, close to final) consolidates a decade of fixes into one spec:

| OAuth 2.0 (2012) | OAuth 2.1 |
|---|---|
| PKCE optional (mobile only) | PKCE required for all authorization code clients |
| Implicit grant | removed |
| Password grant | removed |
| Redirect URI matching loosely specified | exact string matching |
| Bearer tokens in query strings allowed | forbidden |
| Refresh tokens for public clients | must be rotated or sender-constrained |

If you understood lessons 02–07, you already know OAuth 2.1: this lab follows it.

## Where to go next

### OpenID Connect (logging users in)
OAuth gives the app an access token for an API. OIDC adds, on the same flow:
- `scope=openid` → the token response also contains an **ID token**: a signed JWT with
  `iss`, `sub`, `aud` (= your client_id), `exp`, `iat`, `nonce`, plus profile claims.
- The client **validates** the ID token: signature, `iss`, `aud`, `exp`, `nonce`.
- A `/userinfo` endpoint, and discovery at `/.well-known/openid-configuration` with a JWKS of public keys.

### Sender-constrained tokens
- **DPoP** (RFC 9449): the client proves possession of a private key on every request; a
  stolen token is useless without the key.
- **mTLS** (RFC 8705): tokens bound to the client's TLS certificate.

### Other grants and extensions
- **Device Authorization Grant** (RFC 8628): TVs and CLIs (`gh auth login`, "go to example.com/device and enter ABCD-1234").
- **Pushed Authorization Requests** (PAR, RFC 9126): the client POSTs the authorization request on the back channel first, so nothing sensitive or tamperable is in the browser URL.
- **Token Exchange** (RFC 8693): a service trades a token it received for one to call another service.
- **Rich Authorization Requests** (RFC 9396): structured permissions beyond scope strings ("pay €50 to X").

## Capstone projects

Pick one or more. Each is a real step up and uses only `node:crypto`.

1. **Device flow.** Add `POST /device_authorization` and a `/device` page to the AS, and a
   `src/tv.js` client that prints a user code and polls `/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code`, handling
   `authorization_pending` and `slow_down`.
2. **OpenID Connect.** Support `scope=openid`: generate an RSA key pair at startup
   (`generateKeyPairSync`), sign an RS256 ID token, publish the public key as a JWKS, and
   make the client verify it and greet the user by name, including a `nonce` check.
3. **JWT access tokens + JWKS.** Replace opaque tokens with RS256 JWTs (RFC 9068), make
   the RS validate locally using the AS's JWKS, and compare latency and revocation
   behaviour with introspection.
4. **PAR.** Add a `/par` endpoint and make `/authorize` accept only `request_uri` for `demo-web-app`.
5. **A public SPA client.** Serve a static page on `:8081` that does the whole flow in the
   browser with PKCE and no secret (register `demo-public-app`'s redirect accordingly). Then
   read about the Backend-for-Frontend (BFF) pattern and argue which is safer.

## Reading list

- RFC 6749 — The OAuth 2.0 Authorization Framework: https://www.rfc-editor.org/rfc/rfc6749
- RFC 6750 — Bearer Token Usage: https://www.rfc-editor.org/rfc/rfc6750
- RFC 7636 — PKCE: https://www.rfc-editor.org/rfc/rfc7636
- RFC 7662 — Token Introspection: https://www.rfc-editor.org/rfc/rfc7662
- RFC 7009 — Token Revocation: https://www.rfc-editor.org/rfc/rfc7009
- RFC 8414 — Authorization Server Metadata: https://www.rfc-editor.org/rfc/rfc8414
- RFC 9700 — OAuth 2.0 Security Best Current Practice: https://www.rfc-editor.org/rfc/rfc9700
- OAuth 2.1 draft: https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
- OpenID Connect Core: https://openid.net/specs/openid-connect-core-1_0.html
- *OAuth 2.0 Simplified*, Aaron Parecki: https://www.oauth.com/

Tip: read RFC 6749 sections 4.1 and 10 now. After this lab, most of it will read as
familiar.

Next: [09 · DPoP](09-dpop.md)
