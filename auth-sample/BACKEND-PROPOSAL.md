# Proposal: a backend for the sample apps

Status: idea, not started.

Build our own backend for the iOS and Android apps in this folder, one concept at a
time. Today the apps use the lab's Node servers in `src/`.

## Concepts

1. **Separate proof from issuing.** Each grant type has its own code that answers "who
   is asking, and can they prove it?". All of them end in one shared step that issues
   tokens.
2. **Self-contained access tokens.** A signed JWT carries the user, client, scope,
   audience and expiry. An API can check it without calling the Authorization Server.
   The cost: a revoked token works until it expires, unless there is an extra check.
   So access tokens are short-lived.
3. **Signing key kept apart.** Only the signer touches the private key. Each token names
   its key with `kid`, and the public keys are published as a JWKS. Keys can then be
   rotated without breaking tokens already issued.
4. **Refresh tokens are stored records.** Each record holds the user, client, scope,
   status and expiry. Only a hash of the token is stored, so a leaked database does not
   leak usable tokens.
5. **Rotation that tolerates retries.** If the response to a refresh is lost, the app
   retries with the old token. A short grace period allows that. Use of an old token
   after the grace period is treated as theft, and the whole login is revoked.

## Suggested order

1. JWT access tokens, signed with a key generated at startup
2. JWKS endpoint, so the Notes API verifies tokens locally
3. Key rotation using `kid`
4. Hashed refresh tokens
5. Grace period, then reuse detection

## Open decisions

- Extend the Node servers in `src/`, or write a new service?
- After sign-out, an access token may still have minutes left. Should an API accept it
  until it expires, ask the Authorization Server on every request, or check a list of
  revoked token IDs?
- How long should the grace period be?
