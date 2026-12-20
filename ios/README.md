# OAuth Lab — iOS public client

Three tabs: **PKCE** (bearer tokens), **DPoP** (tokens bound to a key on the phone, lesson 09)
and **Passkey** (native login with no web page, lesson 10).

## PKCE tab

A SwiftUI app that logs in to the OAuth Lab as `demo-public-app`, a **public client with
no client secret**. PKCE is the only thing proving the app that redeems the code is the
app that started the login.

## Run

```bash
# terminal 1, repo root: the lab servers (restart if they were running before this app existed)
npm start

# terminal 2
cd ios
tuist generate        # creates OAuthLabPKCE.xcworkspace
open OAuthLabPKCE.xcworkspace
```

Run on an **iOS Simulator** (iOS 17.4+). The simulator shares the Mac's network, so
`localhost:9000` reaches the lab. A physical phone can't reach `localhost` on your Mac.

## What to try

| Mode | What happens | Lesson |
|------|--------------|--------|
| **Normal** | Full flow. Read the Flow log: the verifier is created in Step 1 but only sent in Step 4. | 03 |
| **Stolen code** | A "malicious app" grabs the code from the redirect and redeems it with its own verifier → `invalid_grant`. The code is burned, so the real app fails too. | 03 |
| **Wrong verifier** | The app itself sends a mismatched verifier → `invalid_grant`. | 03 |
| **Replay last code** | Redeems an already-used code with the right verifier → `invalid_grant` (single use). | 02 |

Watch the `[AS]` lines in the `npm start` terminal while you do these.

## Code map

| File | What's in it |
|------|--------------|
| `Sources/Shared/LabConfig.swift` | client_id, endpoints, redirect URI, hosted vs local. Note: no secret. |
| `Sources/Shared/AuthorizationRequest.swift` | Steps 1–3, shared by both tabs |
| `Sources/PKCE/PKCE.swift` | verifier (`SecRandomCopyBytes`) and S256 challenge (`CryptoKit.SHA256`) |
| `Sources/PKCE/PKCEFlow.swift` | Steps 4–6 with bearer tokens, and the PKCE attack modes |
| `Sources/DPoP/DPoPKey.swift` | P-256 key pair, JWK thumbprint, signing DPoP proofs |
| `Sources/DPoP/DPoPFlow.swift` | Token request with a proof, API calls with proofs, the DPoP attacks |
| `Sources/Passkey/PasskeyAuthenticator.swift` | async wrapper around `ASAuthorizationController` (create / sign with a passkey) |
| `Sources/Passkey/PasskeyFlow.swift` | Passkey registration, `/authorize-challenge` login, token request |

## DPoP tab

| Button | Expected |
|---|---|
| Log in with OAuth Lab (DPoP) | `token_type: "DPoP"`, bound to the key's thumbprint |
| GET … (with proof) | 200. Each call signs a fresh proof. |
| Attacker uses the stolen token | 401: proof signed by a different key |
| Send the token as Bearer | 401: bound tokens can't be downgraded |
| Replay the last proof | 401: `jti` already used |
| Proof made for another URL | 401: `htu` mismatch |
| Generate new key | Your own token becomes unusable: you're the thief now |

After pulling new files, run `tuist generate` again: the Xcode project lists files explicitly.

## Native-app details worth knowing (RFC 8252)

- **System browser, not a WebView.** `ASWebAuthenticationSession` shows the AS's page
  in a Safari context the app can't read. In a `WKWebView`, the app could read the
  password the user types, which defeats the purpose of OAuth.
- **Private-use URI scheme in reverse-DNS form:** `com.oauthlab.demo:/callback`.
- **The scheme isn't registered in Info.plist.** `ASWebAuthenticationSession` catches the
  callback itself. A scheme registered system-wide (`CFBundleURLTypes`) can be claimed by
  another app too. That's the code-interception attack the "Stolen code" mode simulates.
- **Universal Links** (`https://` redirects verified with an `apple-app-site-association`
  file) are stronger still, because only the domain owner's app can claim them. They need a
  real domain, so the lab doesn't use them.
- **`.ephemeral` browser session:** no cookies shared with Safari, and no
  "wants to use … to sign in" prompt.

## Passkey tab

Native login for a first-party app: no web page, no password, no client secret (lesson 10).
It always uses the hosted servers, because passkeys need a real HTTPS domain.

Setup (needs a **paid** Apple Developer team; free teams can't use Associated Domains):

1. Render dashboard → `oauth2-lab-2d8c6b-as` → Environment: `APPLE_APP_IDS=<TEAM ID>.com.oauthlab.demo`.
2. `TUIST_TEAM_ID=<TEAM ID> tuist generate`, then run.
3. Simulator: Features → Face ID → Enrolled.

| Button | Expected |
|---|---|
| Create a passkey for this account | Face ID sheet, then `registered: true` |
| Sign in with passkey | `insufficient_authorization` → Face ID → `authorization_code` → access token |
| GET /api/profile | 200 |
