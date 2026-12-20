# 01 · The problem OAuth solves

## The password anti-pattern

Around 2007, sites that wanted to "find your friends" asked for your email **password**
so they could log in as you and read your address book. That meant:

- The site could do *anything* you can do: read all mail, send mail, change your password.
- You couldn't take access back without changing your password (breaking every other site you'd given it to).
- If that site got breached, your email account went with it.
- Your email provider couldn't tell the site's activity from yours.

OAuth 2.0 (RFC 6749, 2012) replaces "give the app your password" with
**"let the app ask your provider for a limited, revocable key."**
That key is an **access token**. It is:

| Property | Password | Access token |
|----------|----------|--------------|
| Who sees it | the app | the app, but your password stays with the provider |
| Power | everything | only the **scopes** you approved |
| Lifetime | until you change it | minutes |
| Revocable per app | no | yes |
| Attributable | no | the provider knows which app used it |

## The four roles

Every OAuth conversation has these parties. The lab runs each one so you can read its code.

| Role | Plain English | In this lab |
|------|---------------|-------------|
| **Resource Owner** | the user who owns the data and can grant access | you, logging in as `alice` |
| **Client** | the app that wants access | Demo Web App, `:8080`, `src/client.js` |
| **Authorization Server (AS)** | checks who you are, asks your consent, issues tokens | `:9000`, `src/auth-server.js` |
| **Resource Server (RS)** | the API holding the data; accepts tokens | Notes API, `:9001`, `src/resource-server.js` |

Often the AS and RS belong to the same company (Google's login server and the Gmail API),
but they are **separate roles**, and this lab keeps them as separate servers that only
talk over HTTP.

## Vocabulary

| Term | Meaning |
|------|---------|
| **Scope** | a named permission, e.g. `notes:read`. Clients request scopes; users approve; the RS enforces them. |
| **Authorization code** | a short-lived, single-use voucher the AS hands the client (via the browser) to exchange for tokens. |
| **Access token** | the key the client sends to the RS. Usually a *bearer* token: whoever holds it can use it. |
| **Refresh token** | a long-lived credential the client uses at the AS to get new access tokens without bothering the user. |
| **Grant type** | a method for obtaining tokens (see below). |
| **Redirect URI** | where the AS sends the browser back to. Registered in advance. |
| **Confidential client** | has a backend that can keep a secret (our web app). |
| **Public client** | can't keep a secret: mobile apps, single-page apps, CLIs (anyone can unpack them). |

## Grant types

| Grant | Use it for | Lesson |
|-------|------------|--------|
| `authorization_code` + PKCE | a user granting an app access. **The** main flow. | 02–04 |
| `refresh_token` | getting a fresh access token later | 06 |
| `client_credentials` | a machine acting on its own behalf, no user | 07 |
| `urn:ietf:params:oauth:grant-type:device_code` | TVs/CLIs with no browser (RFC 8628) | 08 |
| ~~`implicit`~~ | removed in OAuth 2.1: tokens leaked via the URL | 08 |
| ~~`password`~~ | removed in OAuth 2.1: it's the anti-pattern above | 08 |

## OAuth is *authorization*, not *authentication*

OAuth answers **"may this app access this API?"** It does not, by itself, tell the app
**who the user is**. An access token is meant for the RS, not for the client to read.

"Log in with Google" is **OpenID Connect (OIDC)**, a layer on top of OAuth that adds an
**ID token** (a signed JWT saying who logged in) and a `/userinfo` endpoint. Learn OAuth
first; OIDC will then be a small step (lesson 08).

## Hands-on

1. Start the lab: `npm start`.
2. Open the three parties in separate tabs and notice they are different "sites":
   - http://localhost:8080 — the client (orange)
   - http://localhost:9000 — the AS (purple). Look at the registered-clients table.
   - http://localhost:9001/api/notes — the RS. You get `401`: no token.
3. Read the AS's discovery document. Clients use this to find endpoints automatically:
   ```bash
   curl -s http://localhost:9000/.well-known/oauth-authorization-server
   ```
4. Skim the header comment of each file in `src/`. Don't read the bodies yet.

## Check yourself

<details><summary>1. Which party sees alice's password?</summary>

Only the Authorization Server. The client never does; that's the point.
</details>

<details><summary>2. Why does the RS need to trust the AS?</summary>

The RS doesn't authenticate users itself. It accepts tokens and must be able to verify
they were issued by an AS it trusts, for the right scopes, and haven't expired. In the lab
it asks the AS directly (introspection).
</details>

<details><summary>3. Is "an app has a valid access token for my API" proof of who the user is?</summary>

No. That's authorization, not authentication. A token may have been issued to a different
client and replayed, and many tokens say nothing about the user. Use OIDC ID tokens to
log users in.
</details>

<details><summary>4. Is a mobile app a public or confidential client? Why?</summary>

Public. Anything shipped to users' devices can be decompiled, so a secret embedded in it
isn't secret.
</details>

Next: [02 · Authorization Code flow](02-authorization-code-flow.md)
