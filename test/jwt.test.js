// Executable spec for signed JWT access tokens (src/shared/jwt.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSigningKey, signJwt, verifyJwt, JwtError } from '../src/shared/jwt.js';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const now = Math.floor(Date.now() / 1000);
const claims = { iss: 'http://as.example', sub: 'alice', client_id: 'demo', scope: 'notes:read', iat: now, exp: now + 120, jti: 'abc' };

test('a signed token verifies with the matching public key and carries its claims', () => {
  const key = createSigningKey();
  const token = signJwt(claims, key);
  assert.equal(token.split('.').length, 3, 'header.payload.signature');
  assert.deepEqual(verifyJwt(token, key), claims);
});

test('changing one claim breaks the signature', () => {
  const key = createSigningKey();
  const [h, , s] = signJwt(claims, key).split('.');
  const forged = b64({ ...claims, sub: 'mallory' });
  assert.throws(() => verifyJwt(`${h}.${forged}.${s}`, key), (e) => e instanceof JwtError && /signature/.test(e.message));
});

test('alg "none" and other algorithms are refused', () => {
  const key = createSigningKey();
  const none = `${b64({ alg: 'none', typ: 'at+jwt', kid: key.kid })}.${b64(claims)}.`;
  assert.throws(() => verifyJwt(none, key), /unsupported alg/);
});

test('a token signed by a different key is refused', () => {
  const ours = createSigningKey();
  const theirs = createSigningKey();
  assert.throws(() => verifyJwt(signJwt(claims, theirs), ours), /unknown kid|bad signature/);
});

test('an expired token is refused', () => {
  const key = createSigningKey();
  const token = signJwt({ ...claims, exp: now - 1 }, key);
  assert.throws(() => verifyJwt(token, key), /expired/);
});

test('the published JWK names the key by its kid', () => {
  const key = createSigningKey();
  assert.equal(key.jwk.kid, key.kid);
  assert.equal(key.jwk.alg, 'ES256');
  assert.equal(key.jwk.crv, 'P-256');
  assert.ok(!('d' in key.jwk), 'the private part never appears in the public JWK');
});
