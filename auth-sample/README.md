# Lab Accounts: a complete native sign-in sample

Two apps, one for iOS and one for Android, that do what a production app's sign-in
does. They use the lab's Authorization Server and Resource Server. Lesson
[11](../lessons/11-accounts-and-sso.md) explains the protocol.

- **Single sign-on across services.** Sign in once, then switch between Notes Berlin,
  Singapore and Tokyo. Each switch is a token exchange (RFC 8693) to a token with that
  service's audience (RFC 8707).
- **Token refresh and secure storage.** The refresh token rotates and is stored in the
  iOS Keychain, or encrypted with an Android Keystore key. Access tokens stay in memory.
  Refreshes are serialized.
- **Sign-in options.** Password, a code by email, a code by SMS, and an authenticator
  app (TOTP) as a second factor.
- **A profile and notes per service.** Same account everywhere, separate data in each.
- **Sign-up with verification.** The account exists only after the user enters the
  code sent to their email or phone.

Neither app has a client secret. The client `lab-auth-app` is public and first-party,
so it may use native screens through `/authorize-challenge`.

## Structure (same on both platforms)

| Layer | iOS (`ios/Sources`) | Android (`android/app/src/main/java/com/oauthlab/accounts`) |
|---|---|---|
| Config | `Core/LabConfig.swift` | `LabConfig.kt` |
| HTTP + request log | `Core/HTTPClient.swift`, `NetworkLog.swift` | `core/HttpClient.kt` |
| Secure storage | `Core/Keychain.swift` | `core/SecureStore.kt` |
| OAuth endpoints | `Auth/AuthAPI.swift` | `auth/AuthApi.kt` |
| Session, refresh, SSO | `Auth/TokenManager.swift` | `auth/TokenManager.kt` |
| API calls, retry on 401 | `Auth/APIClient.swift` | `auth/ApiClient.kt` |
| Sign-in navigation | `Auth/AuthCoordinator.swift` | `auth/AuthCoordinator.kt` |
| Root navigation | `App/AppCoordinator.swift` | `AppCoordinator.kt` |
| Screens | `Features/…` (SwiftUI) | `ui/…` (Compose) |

Coordinators own navigation and talk to the services; screens only display state and
forward taps.

## Run it

By default both apps use the hosted lab servers on Render. They sleep when idle, so the
first request can take about 50 seconds.

To use your own machine instead, run `npm start` in the repo root, then:

- **iOS:** set `useHostedServers = false` in `ios/Sources/Core/LabConfig.swift`.
  Run `tuist generate` in `auth-sample/ios`, open the workspace, run on a simulator.
- **Android:** set `USE_HOSTED_SERVERS = false` in `LabConfig.kt`, then:

  ```bash
  cd auth-sample/android
  ./gradlew installDebug
  adb reverse tcp:9000 tcp:9000
  adb reverse tcp:9001 tcp:9001
  ```

## Demo accounts

| Account | Password | Notes |
|---|---|---|
| `alice@example.com` or `+15550100001` | `wonderland` | email and phone verified; notes in Berlin and Singapore |
| `bob@example.com` | `builder` | email only |

Codes "sent" by email or SMS appear in the app's **Dev inbox**. For the authenticator,
scan the QR code with any TOTP app, or compute a code in the repo root:

```bash
node -e "import('./src/shared/totp.js').then(m => console.log(m.totp('SECRET')))"
```

Accounts, passkeys, notes and profiles are kept in Postgres, so they survive a restart. Sessions and tokens are still in memory, so you sign in again after a restart.
