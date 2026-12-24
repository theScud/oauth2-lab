# OAuth 2.0 Lab

Learn OAuth 2.0 by **running, reading and breaking** a small from-scratch implementation
of every party in the protocol. No frameworks: plain Node.js, so every line of OAuth logic
is in front of you. The one dependency is `pg`, the Postgres driver, for the lab's database.

```
            ┌──────────────────────────┐
            │   You (Resource Owner)   │
            │       in a browser       │
            └─────┬──────────────▲─────┘
       front      │              │  redirects
       channel    ▼              │
 ┌───────────────────────┐   ┌───┴──────────────────────┐
 │ Client  :8080         │   │ Authorization Server     │
 │ "Demo Web App"        │──▶│ :9000  logs you in,      │
 │ src/client.js         │   │ asks consent, issues     │
 └──────────┬────────────┘   │ tokens                   │
            │ Bearer token   │ src/auth-server.js       │
            ▼  back channel  └───────────▲──────────────┘
 ┌───────────────────────┐               │ "is this token valid?"
 │ Resource Server :9001 │───────────────┘  (introspection)
 │ "Notes API"           │
 │ src/resource-server.js│     + src/bot.js — a machine client (no user)
 └───────────────────────┘
```

## Quick start

Requires Node 20+ and a Postgres database. The easy way is `./scripts/bootstrap.sh`, which
installs the tools and starts a local database (`mise run db-start`, on port 54330).

```bash
npm start          # starts all three servers
open http://localhost:8080
```

Log in as `alice / wonderland` (or `bob / builder`) and watch the **Flow log** on the
app's home page: it records every OAuth step the app takes, with the actual requests.

Other commands:

```bash
npm run bot        # machine-to-machine client (needs npm start running)
npm test           # executable spec: small OAuth facts as tests
npm run as         # run one server on its own (also: rs, client)
ACCESS_TOKEN_TTL=20 npm start   # short-lived tokens, for lesson 06
```

## Curriculum

Work through these in order. Each lesson has concepts, a code tour, hands-on steps,
"break it" experiments, exercises and self-check questions.

| #  | Lesson | You'll learn |
|----|--------|--------------|
| 01 | [The problem OAuth solves](lessons/01-the-problem.md) | Roles, tokens, grants, vocabulary, OAuth vs login |
| 02 | [Authorization Code flow](lessons/02-authorization-code-flow.md) | The main flow, front vs back channel |
| 03 | [PKCE](lessons/03-pkce.md) | Code interception, doing the whole flow by hand with curl |
| 04 | [state & redirect_uri](lessons/04-state-and-redirect-uri.md) | CSRF, open redirects, why validation order matters |
| 05 | [Tokens, scopes & the resource server](lessons/05-tokens-scopes-resource-server.md) | Bearer tokens, introspection vs JWT, 401 vs 403 |
| 06 | [Refresh tokens](lessons/06-refresh-tokens.md) | Expiry, rotation, revocation, reuse detection |
| 07 | [Client Credentials](lessons/07-client-credentials.md) | Machine-to-machine access |
| 08 | [Security checklist & what's next](lessons/08-security-and-beyond.md) | OAuth 2.1, BCP, OIDC, capstone projects |
| 09 | [DPoP](lessons/09-dpop.md) | Sender-constrained tokens: a stolen token is useless |
| 10 | [Native login with passkeys](lessons/10-passkeys-native-login.md) | First-party apps: no web page, no secret, no password (WebAuthn + `/authorize-challenge`) |
| 11 | [Accounts and single sign-on](lessons/11-accounts-and-sso.md) | Email/SMS codes, TOTP, verified sign-up, one login for many services (RFC 8707 + 8693), secure token storage |
| 12 | [Signed JWT access tokens](lessons/12-signed-jwt-access-tokens.md) | *Plan.* Self-contained tokens (RFC 9068), ES256 signing, the verification rules that block forgery |

## Code map

| File | Role | Read it for |
|------|------|-------------|
| `src/auth-server.js` | Authorization Server | `/authorize`, `/token`, PKCE check, introspection, revocation |
| `src/client.js` | Confidential web client | building the auth request, `state`, code exchange, refresh |
| `src/resource-server.js` | Protected API | Bearer token validation, scopes, `WWW-Authenticate` |
| `src/bot.js` | Machine client | Client Credentials grant |
| `src/shared/dpop.js` | DPoP proof checks | used by both the AS and the RS |
| `android/` | Android app: PKCE, DPoP and Passkey tabs (free to run) | [android/README.md](android/README.md) |
| `src/shared/webauthn.js`, `cbor.js` | Passkey (WebAuthn) registration and login checks | lesson 10 |
| `ios/` | iOS public client | PKCE tab and DPoP tab, see `ios/README.md` |
| `src/accounts.js`, `src/shared/totp.js` | Users, codes, dev outbox, TOTP | lesson 11 |
| `auth-sample/` | iOS + Android sample: SSO, refresh, OTP/TOTP, sign-up | [auth-sample/README.md](auth-sample/README.md) |
| `src/shared/http.js` | Plumbing | nothing OAuth-specific; skim once |
| `test/flow.test.js` | Executable spec | the rules, stated as assertions |

Useful pages while learning:

- http://localhost:9000 — registered clients
- http://localhost:9000/debug — every code and token the AS holds right now
- http://localhost:9000/.well-known/oauth-authorization-server — discovery metadata

## Demo credentials

| What | id | secret |
|------|----|--------|
| User | `alice` | `wonderland` |
| User | `bob` | `builder` |
| Web app (confidential) | `demo-web-app` | `demo-web-app-secret` |
| Mobile app (public) | `demo-public-app` | *(none)* |
| Machine client | `report-bot` | `report-bot-secret` |
| Resource server | `notes-api` | `notes-api-secret` |

## ⚠️ This is teaching code

It deliberately omits things production needs: HTTPS, hashed client secrets, rate limiting, CSRF/clickjacking protection on the consent form, real user
sessions on the AS, and audit logging. Lesson 08 lists the gaps. Use a maintained library
or provider (Keycloak, Auth0, Okta, Ory, etc.) for real systems.
