// DPoP proof verification (RFC 9449), used by both the AS and the RS.
//
// A DPoP proof is a small JWT the client signs with its own private key for
// EACH request. Its header carries the matching public key (jwk), its payload
// says which request it is for:
//
//   header  { typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } }
//   payload { jti: unique id, htm: "GET", htu: "https://api/x", iat: now,
//             ath: BASE64URL(SHA256(access_token))   <- only when calling an API }
//
// The AS binds the access token to the key's thumbprint (jkt). The RS then
// demands a fresh proof signed by that same key, so a stolen token alone is useless.
import { createHash, createPublicKey, verify } from 'node:crypto';

const MAX_AGE = 60; // seconds a proof stays acceptable
const CLOCK_SKEW = 60; // tolerate clients whose clock runs a little ahead
const seenJtis = new Map(); // jti -> forget-after time. Blocks replaying a captured proof.

export class DPoPError extends Error {}

const b64url = (buf) => Buffer.from(buf).toString('base64url');
export const sha256b64url = (s) => b64url(createHash('sha256').update(s).digest());

// RFC 7638: SHA-256 over the required JWK members, in lexicographic order, no spaces.
export const jwkThumbprint = ({ crv, kty, x, y }) => sha256b64url(JSON.stringify({ crv, kty, x, y }));

// htu is compared without query and fragment (RFC 9449 §4.3).
function normalizeUrl(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch {
    return null;
  }
}

function decodeJson(part) {
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    throw new DPoPError('DPoP proof is not valid base64url JSON');
  }
}

/**
 * Checks a DPoP proof for one request. Throws DPoPError with a readable reason,
 * or returns { jkt } — the thumbprint of the key that signed it.
 */
export function verifyDPoPProof(proof, { method, url, accessToken }) {
  if (!proof) throw new DPoPError('Missing DPoP header');
  const parts = String(proof).split('.');
  if (parts.length !== 3) throw new DPoPError('DPoP proof is not a JWT (header.payload.signature)');
  const header = decodeJson(parts[0]);
  const payload = decodeJson(parts[1]);

  if (header.typ !== 'dpop+jwt') throw new DPoPError('typ must be dpop+jwt');
  if (header.alg !== 'ES256') throw new DPoPError('Only alg ES256 is supported');
  const jwk = header.jwk;
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new DPoPError('jwk must be a P-256 public key');
  if (jwk.d) throw new DPoPError('jwk contains a PRIVATE key. Never send that anywhere!');

  // 1. Signature: proves the sender holds the private key matching jwk.
  let key;
  try {
    key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
  } catch {
    throw new DPoPError('jwk is not a valid P-256 point');
  }
  const signed = Buffer.from(`${parts[0]}.${parts[1]}`);
  // JWS ES256 signatures are raw r||s (64 bytes), which Node calls "ieee-p1363".
  if (!verify('sha256', signed, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url'))) {
    throw new DPoPError('Signature does not verify with the jwk in the header');
  }

  // 2. Is this proof for THIS request?
  if (payload.htm !== method) throw new DPoPError(`Proof is for method ${payload.htm}, request is ${method}`);
  if (normalizeUrl(payload.htu) !== normalizeUrl(url)) throw new DPoPError(`Proof is for ${payload.htu}, request is ${url}`);

  // 3. Fresh, and never seen before.
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.iat !== 'number' || payload.iat < now - MAX_AGE || payload.iat > now + CLOCK_SKEW) {
    throw new DPoPError('Proof is too old or from the future (iat)');
  }
  if (typeof payload.jti !== 'string' || !payload.jti) throw new DPoPError('Proof has no jti');
  for (const [jti, forgetAt] of seenJtis) if (forgetAt < now) seenJtis.delete(jti);
  if (seenJtis.has(payload.jti)) throw new DPoPError('Proof was already used (replayed jti)');

  // 4. At an API: the proof must be made for this exact access token.
  if (accessToken !== undefined && payload.ath !== sha256b64url(accessToken)) {
    throw new DPoPError('ath does not match the access token');
  }

  seenJtis.set(payload.jti, now + MAX_AGE + CLOCK_SKEW);
  return { jkt: jwkThumbprint(jwk) };
}
