// Native passkey login (lesson 10): WebAuthn + draft-ietf-oauth-first-party-apps.
// A small software authenticator stands in for the iPhone's Secure Enclave.
import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

process.env.LAB_PORT_OFFSET = '12000';
process.env.APPLE_APP_IDS = 'ABCDE12345.com.oauthlab.demo';
process.env.ANDROID_APPS = 'com.oauthlab.demo=F5:A1:8D:4D:CA:D3:24:95:3A:96:98:51:DD:B1:A9:34:D5:17:B4:EE:B2:81:F8:CD:4E:86:10:02:32:36:29:BB';
const ANDROID_ORIGIN = 'android:apk-key-hash:9aGNTcrTJJU6lphR3bGpNNUXtO6ygfjNToYQAjI2Kbs';
const { server: as } = await import('../src/auth-server.js');
const { server: rs } = await import('../src/resource-server.js');
const { AS_URL: AS, RS_URL: RS } = await import('../src/shared/config.js');

before(async () => {
  for (const s of [as, rs]) if (!s.listening) await once(s, 'listening');
});
after(() => { as.close(); rs.close(); });

const sha256 = (d) => createHash('sha256').update(d).digest();
const b64url = (d) => Buffer.from(d).toString('base64url');

// --- just enough CBOR encoding to build an attestationObject ---
function cbor(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b;
  };
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === 'string') { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  throw new Error('cbor: unsupported');
}

// --- a software passkey authenticator ---
function makeAuthenticator({ rpId = new URL(AS).hostname, origin = new URL(AS).origin } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const credentialId = randomBytes(16);
  const flags = (uv = true, at = false) => 0x01 | (uv ? 0x04 : 0) | (at ? 0x40 : 0);
  const authData = (f, count, extra = Buffer.alloc(0)) => {
    const c = Buffer.alloc(4); c.writeUInt32BE(count);
    return Buffer.concat([sha256(rpId), Buffer.from([f]), c, extra]);
  };
  const clientData = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin }));
  return {
    id: b64url(credentialId),
    create(challenge) {
      const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(x, 'base64url')], [-3, Buffer.from(y, 'base64url')]]);
      const len = Buffer.alloc(2); len.writeUInt16BE(credentialId.length);
      const attested = Buffer.concat([Buffer.alloc(16), len, credentialId, cbor(cose)]);
      const att = new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData(flags(true, true), 0, attested)]]);
      return { credential_id: this.id, client_data_json: b64url(clientData('webauthn.create', challenge)), attestation_object: b64url(cbor(att)) };
    },
    get(challenge, { uv = true, count = 0, type = 'webauthn.get' } = {}) {
      const ad = authData(flags(uv), count);
      const cd = clientData(type, challenge);
      const sig = sign('sha256', Buffer.concat([ad, sha256(cd)]), privateKey); // DER, as WebAuthn uses
      return { credential_id: this.id, client_data_json: b64url(cd), authenticator_data: b64url(ad), signature: b64url(sig) };
    },
  };
}

const post = (path, form) => fetch(`${AS}${path}`, { method: 'POST', body: new URLSearchParams(form) });

async function register(auth, username = 'alice', password = 'wonderland') {
  const opts = await (await post('/passkey/register/options', { username, password })).json();
  const res = await post('/passkey/register', { registration_session: opts.registration_session, ...auth.create(opts.challenge) });
  return { opts, res, body: await res.json() };
}

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: b64url(sha256(verifier)) };
}

async function startChallenge(clientId = 'demo-public-app', p = pkce()) {
  const res = await post('/authorize-challenge', {
    client_id: clientId, scope: 'profile notes:read', code_challenge: p.challenge, code_challenge_method: 'S256',
  });
  return { status: res.status, body: await res.json(), pkce: p };
}

async function passkeyLogin(auth) {
  const start = await startChallenge();
  const res = await post('/authorize-challenge', { auth_session: start.body.auth_session, ...auth.get(start.body.passkey.challenge) });
  return { start, status: res.status, body: await res.json() };
}

test('apple-app-site-association lists the iOS app', async () => {
  const body = await (await fetch(`${AS}/.well-known/apple-app-site-association`)).json();
  assert.deepEqual(body, { webcredentials: { apps: ['ABCDE12345.com.oauthlab.demo'] } });
});

test('assetlinks.json lists the Android app and its signing cert', async () => {
  const [entry] = await (await fetch(`${AS}/.well-known/assetlinks.json`)).json();
  assert.deepEqual(entry.relation, ['delegate_permission/common.get_login_creds']);
  assert.equal(entry.target.package_name, 'com.oauthlab.demo');
});

test('the Android app (origin android:apk-key-hash:…) can register and log in', async () => {
  const auth = makeAuthenticator({ origin: ANDROID_ORIGIN });
  assert.equal((await register(auth)).body.registered, true);
  assert.equal((await passkeyLogin(auth)).status, 200);
});

test('an Android app signed with another key is rejected', async () => {
  const { res } = await register(makeAuthenticator({ origin: 'android:apk-key-hash:somebody-elses-key' }));
  assert.equal(res.status, 400);
});

test('register a passkey, log in with it, call the API: no browser, no secret, no password', async () => {
  const auth = makeAuthenticator();
  const { opts, body: reg } = await register(auth);
  assert.equal(opts.rp.id, 'localhost');
  assert.equal(reg.registered, true);

  const login = await passkeyLogin(auth);
  assert.equal(login.start.status, 400);
  assert.equal(login.start.body.error, 'insufficient_authorization');
  assert.equal(login.status, 200, JSON.stringify(login.body));

  const tok = await (await post('/token', {
    grant_type: 'authorization_code', client_id: 'demo-public-app',
    code: login.body.authorization_code, code_verifier: login.start.pkce.verifier,
  })).json();
  assert.equal(tok.token_type, 'Bearer', JSON.stringify(tok));

  const profile = await fetch(`${RS}/api/profile`, { headers: { Authorization: `Bearer ${tok.access_token}` } });
  assert.equal(profile.status, 200);
  assert.equal((await profile.json()).sub, 'alice');
});

test('PKCE still applies: a stolen code is useless without the verifier', async () => {
  const auth = makeAuthenticator();
  await register(auth);
  const login = await passkeyLogin(auth);
  const res = await post('/token', { grant_type: 'authorization_code', client_id: 'demo-public-app', code: login.body.authorization_code, code_verifier: pkce().verifier });
  assert.equal((await res.json()).error, 'invalid_grant');
});

test('a third-party client is told to use the browser', async () => {
  const start = await startChallenge('demo-web-app');
  assert.equal(start.body.error, 'redirect_to_web');
});

test('registration needs the account password', async () => {
  const res = await post('/passkey/register/options', { username: 'alice', password: 'nope' });
  assert.equal(res.status, 401);
});

test('a passkey made for another domain (phishing site) is rejected', async () => {
  const phish = makeAuthenticator({ rpId: 'evil.example', origin: 'https://evil.example' });
  const { res, body } = await register(phish);
  assert.equal(res.status, 400);
  assert.match(body.error_description, /origin|RP ID/);
});

test('wrong key, replay, no Face ID, unknown passkey: all refused', async () => {
  const auth = makeAuthenticator();
  await register(auth);

  // An attacker's key claiming alice's credential id
  const thief = makeAuthenticator();
  const start1 = await startChallenge();
  const forged = { ...thief.get(start1.body.passkey.challenge), credential_id: auth.id };
  let res = await post('/authorize-challenge', { auth_session: start1.body.auth_session, ...forged });
  assert.match((await res.json()).error_description, /signature/);

  // Replaying a valid assertion: the auth_session is single use
  const start2 = await startChallenge();
  const assertion = auth.get(start2.body.passkey.challenge);
  assert.equal((await post('/authorize-challenge', { auth_session: start2.body.auth_session, ...assertion })).status, 200);
  res = await post('/authorize-challenge', { auth_session: start2.body.auth_session, ...assertion });
  assert.equal((await res.json()).error, 'invalid_session');

  // Signed for an old challenge
  const start3 = await startChallenge();
  res = await post('/authorize-challenge', { auth_session: start3.body.auth_session, ...auth.get(start2.body.passkey.challenge) });
  assert.match((await res.json()).error_description, /challenge/);

  // No user verification (UV flag off)
  const start4 = await startChallenge();
  res = await post('/authorize-challenge', { auth_session: start4.body.auth_session, ...auth.get(start4.body.passkey.challenge, { uv: false }) });
  assert.match((await res.json()).error_description, /UV/);

  // Never registered
  const stranger = makeAuthenticator();
  const start5 = await startChallenge();
  res = await post('/authorize-challenge', { auth_session: start5.body.auth_session, ...stranger.get(start5.body.passkey.challenge) });
  assert.match((await res.json()).error_description, /No passkey/);
});
