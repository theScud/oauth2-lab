// WebAuthn / passkey verification (W3C Web Authentication Level 3), server side.
//
// A passkey is a key pair. The private key lives in the user's device (Secure
// Enclave, synced through iCloud Keychain). The server keeps only the PUBLIC key.
//
//   Registration ("create"): device makes a key pair, sends us the public key.
//   Login        ("get")   : device signs our random challenge, we check the
//                            signature with the stored public key.
//
// Nothing secret ever travels over the network, and a passkey is tied to one
// domain (the RP ID), so a phishing site on another domain can't use it.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { decode, decodeFirst } from './cbor.js';

export class WebAuthnError extends Error {}

const sha256 = (data) => createHash('sha256').update(data).digest();
const fromB64url = (s, name) => {
  if (typeof s !== 'string' || s === '') throw new WebAuthnError(`${name} is missing`);
  return Buffer.from(s, 'base64url');
};

// authenticatorData flag bits (WebAuthn §6.1)
const FLAG_UP = 0x01; // User Present: someone touched/looked at the device
const FLAG_UV = 0x04; // User Verified: Face ID / Touch ID / device passcode
const FLAG_AT = 0x40; // Attested credential data included (registration only)

// ---------------------------------------------------------------------------
// clientDataJSON: built by the OS/browser, NOT by the app. It says what the
// authenticator was asked to do, for which challenge, and on which origin.
// ---------------------------------------------------------------------------
function checkClientData(clientDataB64, { type, challenge, origin }) {
  const raw = fromB64url(clientDataB64, 'client_data_json');
  let data;
  try {
    data = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new WebAuthnError('client_data_json is not JSON');
  }
  if (data.type !== type) throw new WebAuthnError(`clientData.type is "${data.type}", expected "${type}"`);
  // Our challenge, signed: proves the response is fresh, not a replay.
  if (data.challenge !== challenge) throw new WebAuthnError('clientData.challenge does not match the challenge we issued');
  // Browsers and iOS apps: origin = https://<RP ID>. iOS only lets an app use that
  // RP ID if the domain lists it in apple-app-site-association.
  // Android apps: origin = android:apk-key-hash:<hash of the app's signing cert>,
  // and Android checks the domain lists the app in assetlinks.json.
  const origins = [origin].flat();
  if (!origins.includes(data.origin)) {
    throw new WebAuthnError(`clientData.origin is "${data.origin}", expected one of: ${origins.join(', ')}`);
  }
  return raw;
}

// ---------------------------------------------------------------------------
// authenticatorData: built by the authenticator itself.
//   32 bytes  SHA-256(RP ID)
//    1 byte   flags
//    4 bytes  signCount
//   [registration only] AAGUID(16) | credIdLen(2) | credId | COSE public key
// ---------------------------------------------------------------------------
function parseAuthData(buf, rpId) {
  if (buf.length < 37) throw new WebAuthnError('authenticator data is too short');
  if (!buf.subarray(0, 32).equals(sha256(rpId))) {
    throw new WebAuthnError(`authenticator data is for another RP ID (expected "${rpId}")`);
  }
  const flags = buf[32];
  if (!(flags & FLAG_UP)) throw new WebAuthnError('user presence (UP) flag not set');
  // We demand user verification: the passkey replaces password AND second factor.
  if (!(flags & FLAG_UV)) throw new WebAuthnError('user verification (UV) flag not set');
  const result = { flags, signCount: buf.readUInt32BE(33) };

  if (flags & FLAG_AT) {
    if (buf.length < 55) throw new WebAuthnError('attested credential data is truncated');
    const idLength = buf.readUInt16BE(53);
    result.credentialId = buf.subarray(55, 55 + idLength);
    const { value } = decodeFirst(buf.subarray(55 + idLength));
    result.publicKeyJwk = coseToJwk(value);
  }
  return result;
}

// COSE_Key (RFC 9053) -> JWK. We only accept ES256 on P-256, the passkey default.
function coseToJwk(cose) {
  if (!(cose instanceof Map)) throw new WebAuthnError('credential public key is not a COSE map');
  const [kty, alg, crv, x, y] = [1, 3, -1, -2, -3].map((k) => cose.get(k));
  if (kty !== 2 || alg !== -7 || crv !== 1) {
    throw new WebAuthnError(`unsupported key (kty=${kty}, alg=${alg}, crv=${crv}); only ES256 / P-256`);
  }
  if (x?.length !== 32 || y?.length !== 32) throw new WebAuthnError('bad P-256 coordinates');
  return { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') };
}

/**
 * Registration. Returns what the server stores for this passkey:
 * { credentialId (base64url), publicKeyJwk, signCount }.
 */
export function verifyRegistration({ challenge, rpId, origins, credentialId, clientDataJSON, attestationObject }) {
  checkClientData(clientDataJSON, { type: 'webauthn.create', challenge, origin: origins });

  let attestation;
  try {
    attestation = decode(fromB64url(attestationObject, 'attestation_object'));
  } catch (err) {
    throw err instanceof WebAuthnError ? err : new WebAuthnError(`attestation_object: ${err.message}`);
  }
  // "none": the device doesn't prove what model it is. That's normal for synced
  // passkeys, and all a login system needs. (Enterprises that must allow only
  // certain hardware ask for attestation and check it — see lesson 10's exercises.)
  if (attestation.get('fmt') !== 'none') throw new WebAuthnError(`attestation format "${attestation.get('fmt')}" not supported, use "none"`);

  const authData = parseAuthData(attestation.get('authData'), rpId);
  if (!authData.credentialId) throw new WebAuthnError('no credential in authenticator data (AT flag not set)');
  if (authData.credentialId.toString('base64url') !== credentialId) {
    throw new WebAuthnError('credential_id does not match the one in authenticator data');
  }
  return { credentialId, publicKeyJwk: authData.publicKeyJwk, signCount: authData.signCount };
}

/**
 * Login. `stored` is what verifyRegistration returned. Returns the new signCount.
 */
export function verifyAssertion({ challenge, rpId, origins, stored, clientDataJSON, authenticatorData, signature }) {
  const clientData = checkClientData(clientDataJSON, { type: 'webauthn.get', challenge, origin: origins });
  const authDataRaw = fromB64url(authenticatorData, 'authenticator_data');
  const authData = parseAuthData(authDataRaw, rpId);

  // The authenticator signed: authenticatorData || SHA-256(clientDataJSON).
  // WebAuthn ES256 signatures are DER-encoded (unlike JOSE/DPoP, which use raw r||s).
  const signed = Buffer.concat([authDataRaw, sha256(clientData)]);
  const key = createPublicKey({ key: stored.publicKeyJwk, format: 'jwk' });
  if (!verify('sha256', signed, key, fromB64url(signature, 'signature'))) {
    throw new WebAuthnError('signature does not verify with the registered public key');
  }

  // Synced passkeys (iCloud Keychain) always report 0. A hardware key counts
  // up; if the count ever goes backwards, the key may have been cloned.
  if ((authData.signCount || stored.signCount) && authData.signCount <= stored.signCount) {
    throw new WebAuthnError('signCount did not increase: possible cloned authenticator');
  }
  return { signCount: authData.signCount };
}
