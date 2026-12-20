# 10 · Native login with passkeys (no web page, no secret, no password)

So far every user login went through the AS's web page, as OAuth intends. This lesson
covers the one case where an app may log in natively, and uses a **passkey** instead of
a password.

## When is native login allowed?

Only for a **first-party** app: published by the same organisation as the AS (the
Gmail app logging in to Google). The browser rule exists so a third-party app never
sees what the user types. When the app and the AS are the same company, that reason
disappears.

The IETF draft [OAuth 2.0 for First-Party Applications](https://datatracker.ietf.org/doc/draft-ietf-oauth-first-party-apps/)
standardises this with one new endpoint, the **Authorization Challenge Endpoint**.
Our AS marks `demo-public-app` as `firstParty: true`. Any other client gets
`redirect_to_web`: "use the browser".

## Passkeys in one paragraph

A passkey is a key pair. The device makes it, the private key stays in the Secure
Enclave (synced end-to-end encrypted by iCloud Keychain), and the server stores only
the **public** key. To log in, the server sends a random challenge and the device signs
it after Face ID. Each passkey belongs to one domain, the **RP ID** (relying party). The
OS writes that domain into what gets signed, so a phishing site on another domain
can't use it. Passkeys are not phishable; passwords and SMS codes are.

## The flow

```
 iOS app (public client)                         Authorization Server
 ─────────────────────────                         ────────────────────
 POST /authorize-challenge
   client_id, scope, code_challenge (PKCE) ───────►
                                           ◄─────── 400 insufficient_authorization
                                                    auth_session, passkey.challenge
 Face ID → Secure Enclave signs the challenge
 POST /authorize-challenge
   auth_session, credential_id,
   client_data_json, authenticator_data,
   signature ─────────────────────────────────────►  look up public key, verify
                                           ◄─────── 200 { authorization_code }
 POST /token
   grant_type=authorization_code, code,
   code_verifier ─────────────────────────────────►  PKCE check, as always
                                           ◄─────── access_token
```

Compare with lesson 03:

| | Browser flow (PKCE tab) | Native flow (Passkey tab) |
|---|---|---|
| Who shows the login UI | the AS's web page | the app, plus the iOS passkey sheet |
| How the code returns | redirect to `com.oauthlab.demo:/callback` | JSON response body |
| `redirect_uri` | required, exact match | none |
| Client secret | none (public client) | none (public client) |
| PKCE | yes | yes: the code still needs the verifier |
| Allowed for third-party apps | yes | **no** (`redirect_to_web`) |

`insufficient_authorization` is not a failure. It means "I need more from the user,
here's how". The draft leaves the "how" to the AS. Ours asks for a passkey; another AS
might ask for an OTP, or several steps in a row, each reusing the `auth_session`.

## Registration comes first

A passkey is added to an account that already exists, so the user proves who they are
once:

1. `POST /passkey/register/options` with username and password → challenge, `rp.id`, `user.id`.
2. Device creates a key pair (`webauthn.create`) and returns the public key, packed in a
   CBOR `attestationObject`.
3. `POST /passkey/register` → the AS checks the challenge, origin and RP ID hash, then
   stores `credential id → (user, public key)`.

A real app does this right after sign-up or a normal sign-in ("Save a passkey for next
time?").

## What the AS checks on every login (`src/shared/webauthn.js`)

| Check | Stops |
|---|---|
| `clientDataJSON.challenge` is the one we issued | replayed signatures |
| `clientDataJSON.origin` is `https://<our domain>` | passkeys used for a phishing domain |
| `authenticatorData` starts with SHA-256(RP ID) | the same, checked by the authenticator |
| UV flag set | a login with no Face ID or passcode |
| signature verifies with the stored public key | anyone without the private key |
| signCount went up (if non-zero) | cloned hardware keys |
| `auth_session` is single use | replaying a whole valid request |

## Why iOS needs apple-app-site-association

Any app could ask iOS for a passkey "for google.com". iOS prevents that: an app may use
a domain as its RP ID only if

1. the app has the entitlement `webcredentials:<domain>` (`ios/Project.swift`), and
2. `https://<domain>/.well-known/apple-app-site-association` lists the app as `<TEAM ID>.<bundle id>`.

The domain and the app vouch for each other. That's also why this tab can't use
`localhost`: it needs the hosted AS on a real HTTPS domain.

## Android: assetlinks.json and a different origin

Android uses the same idea with different files:

| | iOS | Android |
|---|---|---|
| Domain vouches for app | `apple-app-site-association` lists `<TEAM ID>.<bundle id>` | `assetlinks.json` lists the package and the SHA-256 of its signing cert |
| `clientDataJSON.origin` | `https://<rp id>` | `android:apk-key-hash:<base64url SHA-256 of the cert>` |

So the AS accepts several origins: its own website's, plus one per Android app it
lists (`ANDROID_APPS`, see `src/shared/config.js`). A phishing app signed with a
different key gets a different origin and is rejected. `test/passkey.test.js`
checks both cases.

## Hands-on

```bash
npm test          # test/passkey.test.js: a software authenticator plays the iPhone
```

Android (free): see [android/README.md](../android/README.md). The emulator needs a Google
Play image, a Google account and a screen lock.

iOS (needs a **paid** Apple Developer account, because free teams can't use Associated Domains):

1. In the Render dashboard, set `APPLE_APP_IDS=<TEAM ID>.com.oauthlab.demo` on the
   `-as` service. Check it at `https://oauth2-lab-2d8c6b-as.onrender.com/.well-known/apple-app-site-association`.
2. `cd ios && TUIST_TEAM_ID=<TEAM ID> tuist generate`, then run.
3. Simulator: Features → Face ID → Enrolled. When the sheet asks, use Features → Face ID → Matching Face.
4. Passkey tab → **Create a passkey** → **Sign in with passkey**. Read each log step.

Note: Render's free plan forgets everything when it sleeps, passkeys included. If login
says "No passkey with this id", create it again. The device's old passkey is replaced,
because the user handle stays the same.

## Exercises

1. Send `client_id=demo-web-app` to `/authorize-challenge`. What comes back, and why
   is that the right answer for a third-party app?
2. The AS currently asks for a passkey from anyone. Add the draft's username step:
   round 1 takes `username`, and if that user has no passkey, return `redirect_to_web`
   so the app falls back to the browser flow.
3. Combine with lesson 09: send a DPoP proof with the token request in `PasskeyFlow`
   so the token is bound to the device too.
4. Accept `packed` attestation and check the AAGUID, so only certain authenticator
   models can register. Why do consumer apps rarely do this?

## Self-check

<details><summary>1. Why isn't native login allowed for every app?</summary>

A third-party app would see what the user enters and could keep it. The browser keeps
the user's credentials away from the app. First-party apps belong to the same company
as the AS, so there's nothing to keep away from them.
</details>

<details><summary>2. Where does the passkey replace the client secret?</summary>

It doesn't. A passkey authenticates the **user**, a client secret authenticates the
**app**. A public app still has no secret. PKCE binds the code to the app instance, and
the passkey proves which user is there.
</details>

<details><summary>3. A phishing site copies our login page. Why can't it get a usable signature?</summary>

The browser or OS writes the real origin into `clientDataJSON`, and the authenticator
uses a passkey only for its own RP ID. The phishing domain gets no passkey offered, and
a signature for the wrong origin fails the AS's origin check.
</details>

Next: [11 · Accounts and single sign-on](11-accounts-and-sso.md)
