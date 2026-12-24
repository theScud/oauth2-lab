# 12 · Signed JWT access tokens

> **Status: plan.** Covers step 1 of [auth-sample/BACKEND-PROPOSAL.md](../auth-sample/BACKEND-PROPOSAL.md).
> The Authorization Server issues JWTs (`src/shared/jwt.js`, `src/auth-server.js`).
> The Resource Server still checks them by introspection. Local verification (the JWKS
> endpoint) is step 2 and gets its own section when it lands.

## Why this lesson

Lesson 05 showed the cost of opaque tokens: every API call makes a round trip to the
Authorization Server. Here the token carries its own claims, signed by the AS. Anyone
holding the public key can check it. The trade-off comes with it: the token can't be
revoked instantly, so it has to be short-lived.

## Concepts

1. **A JWT is three base64url parts.** `header.payload.signature`. The header says which
   algorithm and key were used (`alg`, `kid`). The payload holds the claims. The
   signature covers both.
2. **`typ: at+jwt` (RFC 9068).** Marks the token as an access token, so no one can pass
   an ID token or a DPoP proof off as one.
3. **The claims say who, what and when.** `iss` (who issued it), `sub` (the user),
   `client_id`, `aud` (the one API it's for), `scope`, `iat`, `exp`, `jti` (a unique ID),
   and `cnf.jkt` (the DPoP key, lesson 09).
4. **Verification has rules, and each one blocks an attack.**
   - The algorithm comes from *our* allow-list (ES256), not from the token. Accepting
     `alg: none` lets anyone forge a token.
   - The `kid` must name a key we know. Unknown `kid` = reject.
   - The signature must match. Any change to the payload breaks it.
   - `exp` must be in the future.
5. **A signed token is not a revoked token.** Until `exp`, a JWT is valid everywhere.
   That's why access tokens live 120 seconds here (`ACCESS_TOKEN_TTL`), and why the
   lab keeps the record in memory too. Step 5 of the proposal will decide the rest.

## Code tour

| File | Look at |
|------|---------|
| `src/shared/jwt.js` | `createSigningKey()`: a P-256 key pair and its `kid` (a fingerprint of the public key) |
| `src/shared/jwt.js` | `signJwt()`: `ieee-p1363` signatures, the raw r‖s form JWS uses, not DER |
| `src/shared/jwt.js` | `verifyJwt()`: the four rules above, in order |
| `src/auth-server.js` | `ACCESS_TOKEN_FORMAT` (default `jwt`) and `SIGNING_KEY`, generated at startup |
| `src/auth-server.js` | `issueTokens()`: the claims set, and the record still stored in `accessTokens` |
| `test/jwt.test.js` | The rules, stated as assertions |

## Hands-on

```bash
npm test -- test/jwt.test.js     # the spec for the rules above (6 tests)
npm start
```

Log in at http://localhost:8080 and take the access token from the flow log. It has three
dot-separated parts. Decode the middle one, the payload:

```bash
echo '<payload part>' | base64 -d 2>/dev/null || echo '<payload part>' | tr '_-' '/+' | base64 -d
```

Check that `exp - iat` is 120, `sub` is `alice`, and `client_id` is `demo-web-app`.

Then compare with the old behaviour:

```bash
ACCESS_TOKEN_FORMAT=opaque npm start
```

The token is now a random string with no dots.

## Break it

1. **Edit the payload.** Change `sub` to `bob` and call the Notes API with the edited
   token. The Resource Server still rejects it, because it asks the AS, which knows the
   token is only valid as issued. Now ask: what would happen once the RS verifies locally
   (step 2)? The signature check would reject it.
2. **Change the header.** Set `alg` to `none` and drop the signature. `verifyJwt()`
   refuses it (see `test/jwt.test.js`).
3. **Restart the AS.** Every token stops working, because the signing key is new and the
   records are gone. Find the line in `src/auth-server.js` that causes this, and say why
   it's acceptable for a lab but not in production.

## Exercises

1. Add an `azp` claim (authorized party). When is it different from `aud`?
2. `jti` is generated but not checked anywhere. Sketch how a revoked-ID list would use
   it (proposal open decision 2), and what it costs the API in state.
3. Lifetimes: `ACCESS_TOKEN_TTL` is 120 seconds. Run the flow with 20 and with 3600.
   What breaks first on the client, and what does the refresh flow (lesson 06) save you?

## Check yourself

1. Why does the verifier pick the algorithm from its own list instead of reading `alg`
   from the token?
2. A token has a valid signature and `exp` tomorrow. The user signed out an hour ago.
   Should the API accept it? What would have to be true for the answer to be no?
3. Why does `typ: at+jwt` matter, if the signature already proves the AS issued it?
4. What does `kid` let us do that a single hard-coded public key would not?
