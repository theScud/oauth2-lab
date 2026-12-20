# 06 · Refresh tokens

## Why two tokens?

Bearer access tokens are risky if stolen, so we make them **short-lived** (minutes). But
we don't want to send the user through the login and consent screens every few minutes.

The **refresh token** solves this:

| | Access token | Refresh token |
|---|---|---|
| Sent to | the resource server, on every call | **only** the authorization server |
| Lifetime | minutes | days to months |
| Used for | calling APIs | getting new access tokens |
| If stolen | damage until it expires | serious: needs rotation & revocation |

Because it only travels to the AS, and (for confidential clients) only together with the
client's secret, a refresh token is much harder to steal and use.

```
POST /token
Authorization: Basic <client credentials>

grant_type=refresh_token&refresh_token=...           [&scope=narrower]
```

## Rotation

The lab **rotates** refresh tokens: each use returns a **new** refresh token and
invalidates the old one. If an attacker steals a refresh token and uses it, the legitimate
client's next refresh fails (or vice versa). That's a signal something's wrong.

**Reuse detection** goes further: if an already-used refresh token is presented again, the
AS assumes theft and revokes the **entire grant** (all tokens descended from the original
approval). That's an exercise below; the lab tracks `grantId` to make it possible.

OAuth 2.1 requires public clients' refresh tokens to be either rotated or sender-constrained.

## Scope on refresh

A client may request a **subset** of the original scopes (least privilege for a specific
call). It may never **add** scopes. That would require the user's consent again.

## Revocation

RFC 7009 `/revoke`: the client tells the AS "I'm done", typically at logout. The AS should
also kill access tokens from that grant. Revocation always returns 200, even for unknown
tokens, so it can't be used to test whether a token exists.

## Code tour

- `src/auth-server.js` `grantRefreshToken()`: lookup, client check, scope narrowing, rotation.
- `src/auth-server.js` `issueTokens()`: `refreshScopes` keeps the original grant's scope.
- `src/auth-server.js` `revoke()`: kills the grant's access tokens via `grantId`.
- `src/client.js` `refresh()`, `logout()`.

## Hands-on

1. Restart with short tokens: `ACCESS_TOKEN_TTL=20 npm start`.
2. Log in (`profile` + `notes:read`). Call **GET /api/notes**: 200.
3. Wait until the page says EXPIRED (reload it). Call the API again: 401 `invalid_token`.
4. Click **Refresh token**. Read the log: back-channel request, new `access_token`, new `refresh_token`.
5. Call the API again: 200.
6. Open http://localhost:9000/debug: one refresh token for this grant, and the `grant` id
   is the same as before the refresh.

Now act as the client yourself. On the app's page click the refresh token to reveal it,
and play an attacker who copied it:

```bash
RT=paste-the-refresh-token
C=demo-web-app:demo-web-app-secret
curl -s -u $C http://localhost:9000/token -d grant_type=refresh_token -d refresh_token=$RT   # 200, new pair
curl -s -u $C http://localhost:9000/token -d grant_type=refresh_token -d refresh_token=$RT   # invalid_grant
```

Now click **Refresh token** in the app: it fails too, because the "attacker" already
rotated its token away. That failure is the theft signal rotation gives you. Log out and in
again to continue.

Try narrowing, then widening (each command prints the next refresh token to use):

```bash
curl -s -u $C http://localhost:9000/token -d grant_type=refresh_token -d refresh_token=$NEW_RT -d scope=profile
curl -s -u $C http://localhost:9000/token -d grant_type=refresh_token -d refresh_token=$NEWER_RT -d "scope=profile notes:write"
```

Finally, click **Log out (revoke)** in the app and check `/debug`: the grant's tokens are gone.
A copied access token now gets 401 at the RS.

## Exercises

1. **Auto-refresh in the client.** In `apiRequest()` in `src/client.js`: if the RS answers
   401 with `error="invalid_token"` in `WWW-Authenticate` and we hold a refresh token,
   refresh once and retry. Make sure you can't loop forever. Bonus: refresh proactively
   when `expiresAt` is within 10 s.
2. **Reuse detection.** In `src/auth-server.js`, keep a `Map` of *used* refresh tokens →
   `grantId`. In `grantRefreshToken()`, if a presented token is in that map, revoke every
   access and refresh token with that `grantId` and return `invalid_grant`. Test: refresh
   once (attacker), then refresh with the old token (victim) → whole grant dead, and the
   attacker's new tokens no longer work either.
3. **Code replay.** RFC 6749 §4.1.2 says if an authorization code is used twice, the AS
   SHOULD revoke tokens already issued from it. Implement it the same way.
4. **Absolute lifetime.** Rotation means a grant could live forever. Add a `maxExpiresAt`
   to the grant (e.g. 30 days from the original approval), carried through rotations,
   after which refresh fails and the user must log in again.

## Check yourself

<details><summary>1. Why is a refresh token less exposed than an access token?</summary>

It's only ever sent to the AS (never to APIs), and a confidential client must also
authenticate with its secret to use it.
</details>

<details><summary>2. What does rotation buy you?</summary>

A stolen refresh token becomes detectable: the attacker and the real client both try to use
the same single-use token, and one fails. With reuse detection, the AS revokes the grant.
</details>

<details><summary>3. Why can't a refresh request add scopes?</summary>

The user only consented to the original scopes. More access needs a new authorization request.
</details>

<details><summary>4. Why does client_credentials not return a refresh token?</summary>

The client can authenticate on its own at any time, so it simply requests a new access token.
</details>

Next: [07 · Client Credentials](07-client-credentials.md)
