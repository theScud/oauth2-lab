# 09 · DPoP: tokens a thief can't use

RFC 9449, "Demonstrating Proof of Possession".

## The problem with bearer tokens

A bearer token is cash: whoever holds it can spend it (lesson 05). Tokens leak through
logs, proxies, browser storage, compromised servers. Short lifetimes limit the damage,
but don't stop it.

## The idea: tie the token to a key only the client has

1. The client generates a **key pair** and keeps the private key. On iOS, ideally in
   the Secure Enclave, where it can't be read even by the app.
2. With every request, the client sends a **DPoP proof**: a tiny JWT signed with the
   private key, saying *which request* it's for.
3. At `/token`, the AS reads the public key from the proof and **binds** the token to its
   thumbprint (`jkt`). The response says `token_type: "DPoP"`.
4. At the API, the RS accepts the token only with a **fresh proof signed by that same key**.

A thief who copies the token doesn't have the private key, so can't make proofs.

```
DPoP proof (one per request)
  header  { "typ": "dpop+jwt", "alg": "ES256", "jwk": { public key } }
  payload { "jti":  unique id          -> can't be replayed
            "htm":  "GET"              -> only for this method
            "htu":  "https://…/api/x"  -> only for this URL
            "iat":  now                -> expires within a minute
            "ath":  SHA256(token) }    -> only with this token (API calls only)
  signature: ES256 over header.payload, with the private key
```

```
POST /token                               GET /api/profile
DPoP: <proof: htm=POST htu=/token>        Authorization: DPoP <access_token>
grant_type=authorization_code&…           DPoP: <proof: htm=GET htu=/api/profile ath=…>

→ { "token_type": "DPoP", … }             RS: introspect → cnf.jkt = thumbprint
  AS stores jkt with the token                verify proof, and its key's thumbprint == cnf.jkt
```

## DPoP vs PKCE

Both are "prove you're the same party", at different moments:

| | PKCE | DPoP |
|---|---|---|
| Protects | the **authorization code**, once | the **access & refresh tokens**, on every use |
| Secret | random `code_verifier`, used once | private key, used for the token's whole life |
| Proof | reveal the verifier | sign a new proof per request |

## Code tour

- `src/shared/dpop.js` `verifyDPoPProof()`: every check, in order, with a reason for each failure.
- `src/auth-server.js` `token()`: verifies the proof, passes `dpop.jkt` to the grant; `issueTokens()` stores it; `introspect()` returns `cnf.jkt`.
- `src/auth-server.js` `grantRefreshToken()`: a DPoP-bound refresh token needs a proof from the same key.
- `src/resource-server.js` `requireToken()`: the DPoP branch.
- `ios/Sources/DPoP/DPoPKey.swift`: key, thumbprint, proof signing in ~60 lines of CryptoKit.
- `test/dpop.test.js`: every rule as a test.

## Hands-on (iOS app, DPoP tab)

1. **Log in with OAuth Lab (DPoP).** In the log, read the proof in Step 4a and the
   `token_type: "DPoP"` in Step 5.
2. **GET /api/profile (with proof).** Note the new `jti` and the `ath` claim each time.
3. Try each **Attacks** button and read the `WWW-Authenticate` reason in the log:
   - stolen token + attacker's own key → signature is fine, but the key's thumbprint isn't the bound one
   - token sent as `Bearer` → the RS refuses to downgrade a bound token
   - replayed proof → `jti` already used
   - proof for another URL → `htu` mismatch
4. **Generate new key**, then call the API: you just became the thief. Log in again to bind
   a new token to the new key.

## Exercises

1. **Server nonces** (RFC 9449 §8). A proof can be pre-computed and stolen before use. Make
   the RS answer `401` with a `DPoP-Nonce` header and `error="use_dpop_nonce"`; the client
   retries with `"nonce"` in the proof. Implement both sides.
2. **Bind the code too.** Add the `dpop_jkt` authorization request parameter (§10) so the
   AS refuses to redeem the code with any other key.
3. **Secure Enclave.** Make `DPoPKey` use `SecureEnclave.P256.Signing.PrivateKey` when
   `SecureEnclave.isAvailable` (a real iPhone), falling back to software in the Simulator.
4. **Web client.** Give `src/client.js` its own key (`generateKeyPairSync('ec', …)`) and
   send proofs. Is DPoP worth it for a confidential server-side client? Where are its tokens exposed?

## Check yourself

<details><summary>1. Why does the proof include htm and htu?</summary>

So a proof captured from one request can't be reused for another endpoint or method.
</details>

<details><summary>2. Why is the ath claim needed at the API but not at /token?</summary>

At the API it ties the proof to one specific access token. At `/token` there's no access token yet.
</details>

<details><summary>3. The attacker steals the token AND one valid proof. What can they do?</summary>

Almost nothing: the proof is single-use (`jti`), expires within a minute (`iat`), and only
covers one method + URL. Server nonces (exercise 1) close the remaining gap.
</details>

<details><summary>4. What does DPoP NOT protect against?</summary>

An attacker running code on the device itself, which can ask the app to sign proofs. A
Secure Enclave key stops the key being copied off the device, not used on it.
</details>

Next: [10 · Native login with passkeys](10-passkeys-native-login.md)
