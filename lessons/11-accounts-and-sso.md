# 11 · A real sign-in: accounts, codes, 2FA and one login for many services

Lesson 10 logged in natively with a passkey. A production app needs more:

- several ways to sign in: password, a code by email or SMS, an authenticator app
- a sign-up flow that proves the email or phone belongs to the user
- one login that works for several services, each with its own data
- tokens that stay valid across restarts, stored safely on the device

This lesson builds all of that on the same `/authorize-challenge` endpoint. The sample
apps live in [`auth-sample/`](../auth-sample/README.md): one for iOS (SwiftUI) and one for
Android (Compose).

## The pieces

| Need | Standard | Where |
|------|----------|-------|
| Native sign-in screens | draft-ietf-oauth-first-party-apps | `POST /authorize-challenge` |
| Code bound to the app | RFC 7636 (PKCE) | every attempt makes a new verifier |
| Token only valid for one service | RFC 8707 (resource indicators) | `resource=` on `/authorize-challenge` and `/token` |
| Switch service without signing in | RFC 8693 (token exchange) | `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` |
| Stay signed in | RFC 6749 §6 + rotation | one refresh token, single use |
| Sign out everywhere | RFC 7009 | revoke the refresh token |
| Authenticator app codes | RFC 6238 (TOTP), RFC 4226 (HOTP) | `src/shared/totp.js` |

## Sign-in is a conversation

The app never decides what comes next. It sends what it has, and the AS answers either
with an `authorization_code` or with `insufficient_authorization` and what it needs:

```
POST /authorize-challenge  identifier=alice@example.com, client_id, code_challenge, resource
  ◄── 400 insufficient_authorization  auth_session, methods=[password, email_otp, sms_otp]
POST /authorize-challenge  auth_session, method=email_otp
  ◄── 400 insufficient_authorization  method=email_otp, sent_to=a***e@example.com
POST /authorize-challenge  auth_session, method=email_otp, code=175051
  ◄── 400 insufficient_authorization  methods=[totp]          (only if 2FA is on)
POST /authorize-challenge  auth_session, method=totp, code=492113
  ◄── 200 authorization_code
POST /token  grant_type=authorization_code, code, code_verifier
  ◄── 200 access_token (aud = this service), refresh_token
```

`AuthCoordinator` in each app turns each answer into the next screen. A new factor on
the server (say, a security key) needs a new screen, but no change to the flow.

## Codes by email and SMS

The lab doesn't send real emails or texts. It files each message in a **dev outbox**
under the flow's id (`auth_session` or `verification_id`), and only someone holding that
id can read it: `GET /dev/outbox?ref=…`. The apps show it as a "Dev inbox". Turn it off
with `LAB_OUTBOX=false`.

The rules match a real service: 6 digits, valid 5 minutes, 5 wrong tries end the
session, at most 3 codes per session.

## Don't tell attackers who has an account

A sign-in form that answers "no such user" lets anyone test a list of emails. The AS
avoids that in four places:

1. **Methods.** An unknown email gets the same choices as a known one, based only on
   what kind of identifier it is (email or phone).
2. **Codes.** For an unknown account the AS says "code sent" but sends nothing and
   accepts nothing.
3. **Passwords.** For an unknown account it still runs scrypt against a dummy hash, so
   the response takes as long as a real check.
4. **Sign-up.** Registering an address that already has an account gets the same
   answer as a new one. The owner gets a message: "someone tried to sign up with your
   address".

## Authenticator apps (TOTP)

The AS and the app share a random secret once, through a QR code
(`otpauth://totp/OAuth%20Lab:alice@example.com?secret=…`). After that both compute

```
code = HOTP(secret, floor(unix_time / 30))   →  6 digits
```

so they agree without talking. The AS accepts one 30-second step either side for clock
drift, and remembers the last step used so the same code can't be replayed.

Setup has two steps on purpose: `/account/totp/setup` creates the secret, and
`/account/totp/confirm` turns it on only after a correct code. A failed scan can't lock
the user out.

In this lab TOTP is a **second factor**: it follows a password or an email/SMS code.
A passkey sign-in skips it, because a passkey is already something you have.

## One login, many services

The three services (Berlin, Singapore, Tokyo) run on the RS under
`/services/<id>/api/...`. Each is a different **resource**, and each checks that a
token's `aud` is its own. A Berlin token is refused in Tokyo with 401.

- Sign-in asks for a token for **one** resource (the service you start in).
- Switching service exchanges the current access token for one with the new `aud`
  (RFC 8693). No password, no code: that is the single sign-on.
- A refresh can name any resource too: `grant_type=refresh_token&resource=…`.
- Each resource only gets the scopes that fit it. The account API
  (`{AS}/account`) gets `account`; the services get `profile notes:read notes:write`.

All tokens of one login share a grant. Revoking the refresh token at sign-out kills
every access token of that grant, exchanged ones included.

## Storing tokens on the device

| | iOS | Android |
|---|---|---|
| Refresh token | Keychain, `AfterFirstUnlockThisDeviceOnly` | AES-GCM key in Android Keystore encrypts it; ciphertext in SharedPreferences |
| Access tokens | memory only | memory only |
| Backups | `ThisDeviceOnly` keeps it out of backups | `allowBackup=false` |
| Reinstall | Keychain survives uninstall, so the app clears it on first launch | data deleted with the app |

Refresh tokens rotate: each one works once. Two refreshes at the same time would both
send the same token, and the second would fail. Each app serializes refreshes (an
actor-isolated `Task` on iOS, a `Mutex` on Android) and checks again after waiting.
An `invalid_grant` means the login is over: the app deletes the token and shows the
sign-in screen.

## Try it

1. `npm start`, then run either app with the local config (see
   [`auth-sample/README.md`](../auth-sample/README.md)), or use the hosted servers.
2. Sign in as `alice@example.com` with **Email me a code**. Use the code from the dev inbox.
3. Tap **Notes Singapore**. The status line says "Token exchange (RFC 8693)".
4. **Account → Set up…** the authenticator. Scan the QR with any authenticator app.
5. Sign out and sign in with the password. The AS now asks for the authenticator code.
6. **Tokens → Expire access tokens**, then open Notes: the app refreshes.
7. **Create account** with a new email and verify it from the dev inbox.

`test/accounts.test.js` checks the same rules without an app.

## Check yourself

<details><summary>1. Why does the AS give an unknown email the same sign-in choices?</summary>

A different answer would tell anyone which emails have accounts. The choices depend
only on the identifier's type, so the screen leaks nothing.
</details>

<details><summary>2. Why exchange the token when switching service instead of asking for every audience at sign-in?</summary>

A token for every service is valid everywhere: one leak exposes all of them. With
resource indicators each token works in one place, and the app gets the next one only
when it needs it.
</details>

<details><summary>3. Two screens refresh at the same moment. What goes wrong without a lock?</summary>

Both send the same refresh token. The first one rotates it, so the second is
`invalid_grant` and the app signs the user out. The lock makes the second wait and then
reuse the first one's new access token.
</details>
