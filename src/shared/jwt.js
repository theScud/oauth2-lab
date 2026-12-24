// Signed JWT access tokens (RFC 7519 + RFC 9068 "at+jwt"), ES256 only.
//
// A JWT is three base64url parts: header.payload.signature.
//   header    { alg: "ES256", typ: "at+jwt", kid }   which key signed it
//   payload   the claims: iss, sub, aud, client_id, scope, iat, exp, jti, cnf
//   signature ECDSA P-256 over "header.payload", made with the AS private key
//
// Anyone with the PUBLIC key can check the signature. That is what lets a
// resource server verify a token without asking the Authorization Server.
// (Step 2 of auth-sample/BACKEND-PROPOSAL.md publishes the public key as a JWKS.)

import { generateKeyPairSync, sign, verify, createHash } from 'node:crypto';

const b64url = (buf) => Buffer.from(buf).toString('base64url');

// The Authorization Server's signing key. Generated at startup, so a restart
// invalidates tokens issued before it (in-memory state is lost on restart too).
export function createSigningKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  // kid = a short fingerprint of the public key, so the key can be named in every token.
  const kid = createHash('sha256').update(JSON.stringify({ crv: jwk.crv, x: jwk.x, y: jwk.y })).digest('base64url').slice(0, 16);
  return { privateKey, publicKey, kid, jwk: { ...jwk, kid, use: 'sig', alg: 'ES256' } };
}

export function signJwt(claims, key) {
  const header = b64url(JSON.stringify({ alg: 'ES256', typ: 'at+jwt', kid: key.kid }));
  const payload = b64url(JSON.stringify(claims));
  // dsaEncoding 'ieee-p1363' = the raw r||s form JWS uses, not DER.
  const sig = sign('sha256', Buffer.from(`${header}.${payload}`), { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  return `${header}.${payload}.${b64url(sig)}`;
}

export class JwtError extends Error {}

// Returns the claims if the token is a valid, unexpired JWT signed by `key`.
// Throws JwtError otherwise. Never trusts the header's alg or key choice blindly.
export function verifyJwt(token, key, nowSeconds = Math.floor(Date.now() / 1000)) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new JwtError('not a JWT');
  const [h, p, s] = parts;
  let header;
  try { header = JSON.parse(Buffer.from(h, 'base64url').toString()); } catch { throw new JwtError('bad header'); }
  if (header.alg !== 'ES256') throw new JwtError('unsupported alg'); // reject "none" and anything else
  if (header.kid !== key.kid) throw new JwtError('unknown kid');
  const ok = verify('sha256', Buffer.from(`${h}.${p}`), { key: key.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'));
  if (!ok) throw new JwtError('bad signature');
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
  if (typeof claims.exp !== 'number' || claims.exp < nowSeconds) throw new JwtError('expired');
  return claims;
}
