# OAuth Lab — Android public client

Kotlin + Jetpack Compose. Three tabs, mirroring the iOS app in `../ios`:

| Tab | What it shows | Lesson |
|---|---|---|
| **PKCE** | Authorization code + PKCE in a Custom Tab, bearer tokens, and the attacks PKCE stops | 03, 04 |
| **DPoP** | Tokens bound to a key in the Android Keystore; stolen-token, downgrade, replay and wrong-URL attacks | 09 |
| **Passkey** | Native login with Credential Manager: no web page, no password, no client secret | 10 |

Everything here is free: no paid developer account needed.

## Run

Android Studio → Open → `android/` → Run. Or from a terminal:

```bash
cd android
./gradlew installDebug      # needs JAVA_HOME, e.g. Android Studio's: "/Applications/Android Studio.app/Contents/jbr/Contents/Home"
```

The app uses the hosted servers (`LabConfig.USE_HOSTED_SERVERS`). For `npm start` on your
computer instead, set it to `false` and run `adb reverse tcp:9000 tcp:9000 && adb reverse tcp:9001 tcp:9001`.
The free Render servers sleep: the first request can take ~50 s.

## Passkey tab setup

Passkeys live in Google Password Manager, so the emulator needs:

1. A **Google Play** system image (Device Manager → Create device → an image whose
   "Services" column says *Google Play*). Plain "Google APIs" images may not offer passkeys.
2. A Google account signed in (Settings → Passwords & accounts), any free account.
3. A screen lock (Settings → Security → PIN). Passkeys require one.

The server side is already set up. Android checks that the AS's
`/.well-known/assetlinks.json` lists `com.oauthlab.demo` with this app's signing
certificate. The app is signed with `app/debug.keystore`, which is committed so every
machine produces the same certificate:

```
SHA-256 F5:A1:8D:4D:CA:D3:24:95:3A:96:98:51:DD:B1:A9:34:D5:17:B4:EE:B2:81:F8:CD:4E:86:10:02:32:36:29:BB
```

`render.yaml` gives that value to the AS as `ANDROID_APPS`. Lab only: a published key means
anyone can sign an app that the AS trusts. A real app lists only its release key.

Origins differ from iOS: Android puts `android:apk-key-hash:<base64url SHA-256 of the cert>`
in `clientDataJSON`, not `https://<domain>`. The AS derives that from `ANDROID_APPS` too.

## Code map

| File | What's in it |
|---|---|
| `LabConfig.kt` | client_id, endpoints, redirect URI. No secret. |
| `MainActivity.kt` | Tabs; receives the `com.oauthlab.demo:/callback` redirect (`singleTask` + `onNewIntent`) |
| `shared/AuthorizationRequest.kt` | Steps 1–3 for PKCE and DPoP: PKCE pair, Custom Tab, waiting for the redirect |
| `shared/Pkce.kt`, `Encoding.kt` | verifier and S256 challenge, base64url, SHA-256 |
| `pkce/PkceScreen.kt` | Token request, API calls, PKCE attack modes |
| `dpop/DPoPKey.kt` | Android Keystore P-256 key, JWK thumbprint, proofs (DER → raw r‖s) |
| `dpop/DPoPScreen.kt` | DPoP login, API calls with proofs, the attacks |
| `passkey/PasskeyScreen.kt` | Passkey registration and `/authorize-challenge` login with Credential Manager |

## iOS vs Android

| | iOS | Android |
|---|---|---|
| Browser login | `ASWebAuthenticationSession` catches the redirect itself | Custom Tab + intent filter: the scheme is registered system-wide |
| DPoP key | CryptoKit | Android Keystore |
| Passkeys | `ASAuthorizationController` | Credential Manager |
| App ↔ domain proof | `apple-app-site-association` + paid Team ID | `assetlinks.json` + signing cert fingerprint (free) |
| Passkey origin | `https://<rp id>` | `android:apk-key-hash:<cert hash>` |
