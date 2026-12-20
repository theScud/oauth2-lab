# PKCE Demo — iOS public client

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
| `Sources/LabConfig.swift` | client_id, endpoints, redirect URI. Note: no secret. |
| `Sources/PKCE.swift` | verifier (`SecRandomCopyBytes`) and S256 challenge (`CryptoKit.SHA256`) |
| `Sources/OAuthFlow.swift` | Steps 1–6, the attack modes, the token request without a secret |
| `Sources/ContentView.swift` | UI |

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
