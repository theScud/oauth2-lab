// Native accounts and single sign-on (lesson 11): sign-up with verification,
// password / email code / SMS code / authenticator login, one login for many
// services (RFC 8707 + RFC 8693), and per-service profiles and notes.
import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';

process.env.LAB_PORT_OFFSET = '13000';
const { server: as } = await import('../src/auth-server.js');
const { server: rs } = await import('../src/resource-server.js');
const { AS_URL: AS, SERVICES, ACCOUNT_RESOURCE } = await import('../src/shared/config.js');
const { totp, totpStep } = await import('../src/shared/totp.js');

before(async () => {
  for (const s of [as, rs]) if (!s.listening) await once(s, 'listening');
});
after(() => { as.close(); rs.close(); });

const CLIENT = 'lab-auth-app';
const SCOPE = 'profile notes:read notes:write account';
const [BERLIN, SINGAPORE, TOKYO] = SERVICES;
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

async function call(method, url, { form, token } = {}) {
  const res = await fetch(url.startsWith('http') ? url : `${AS}${url}`, {
    method,
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body: form ? new URLSearchParams(form) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}
const post = (url, form, token) => call('POST', url, { form, token });
const get = (url, token) => call('GET', url, { token });

const lastCode = async (ref) => {
  const { body } = await get(`/dev/outbox?ref=${ref}`);
  return /\b(\d{6})\b/.exec(body.messages.at(-1)?.text ?? '')?.[1];
};

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

/** Round 1 of a native sign-in. */
async function start(identifier, resource = BERLIN.resource) {
  const p = pkce();
  const r = await post('/authorize-challenge', {
    client_id: CLIENT, scope: SCOPE, code_challenge: p.challenge, code_challenge_method: 'S256', resource, identifier,
  });
  return { ...r, pkce: p, session: r.body.auth_session };
}

const step = (session, form) => post('/authorize-challenge', { auth_session: session, ...form });

const redeem = async (code, verifier) =>
  (await post('/token', { grant_type: 'authorization_code', client_id: CLIENT, code, code_verifier: verifier })).body;

async function loginWithPassword(identifier, password, resource) {
  const s = await start(identifier, resource);
  const done = await step(s.session, { method: 'password', password });
  return redeem(done.body.authorization_code, s.pkce.verifier);
}

const tokenFor = async (refreshToken, resource) =>
  (await post('/token', { grant_type: 'refresh_token', client_id: CLIENT, refresh_token: refreshToken, resource })).body;

// ---------------------------------------------------------------------------

test('start: the methods offered depend on the account, and unknown accounts look like real ones', async () => {
  assert.deepEqual((await start('alice@example.com')).body.methods, ['password', 'email_otp', 'sms_otp']);
  assert.deepEqual((await start('bob@example.com')).body.methods, ['password', 'email_otp']);
  // Nobody has this address, yet the answer has the same shape: no enumeration.
  const ghost = await start('nobody@example.com');
  assert.equal(ghost.body.error, 'insufficient_authorization');
  assert.deepEqual(ghost.body.methods, ['password', 'email_otp']);
});

test('password login: code → token for one service (aud), refresh token kept', async () => {
  const tokens = await loginWithPassword('alice@example.com', 'wonderland', BERLIN.resource);
  assert.ok(tokens.refresh_token);
  assert.equal(tokens.scope, 'profile notes:read notes:write'); // no "account" scope on a service token
  const profile = await get(`${BERLIN.resource}/api/profile`, tokens.access_token);
  assert.equal(profile.status, 200);
  assert.equal(profile.body.display_name, 'Alice Liddell');
});

test('email and SMS codes: send, then verify; a wrong code costs an attempt', async () => {
  for (const [identifier, method] of [['alice@example.com', 'email_otp'], ['+15550100001', 'sms_otp']]) {
    const s = await start(identifier);
    const sent = await step(s.session, { method });
    assert.equal(sent.body.error, 'insufficient_authorization');
    assert.equal(sent.body.method, method);
    assert.match(sent.body.sent_to, method === 'email_otp' ? /^a\*\*\*e@example\.com$/ : /^\+15•+0001$/);

    const wrong = await step(s.session, { method, code: '000000' === (await lastCode(s.session)) ? '111111' : '000000' });
    assert.equal(wrong.body.error, 'access_denied');
    assert.equal(wrong.body.attempts_left, 4);

    const ok = await step(s.session, { method, code: await lastCode(s.session) });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.ok((await redeem(ok.body.authorization_code, s.pkce.verifier)).access_token);
  }
});

test('codes for an unknown account are never sent and never accepted', async () => {
  const s = await start('ghost@example.com');
  await step(s.session, { method: 'email_otp' });
  const { body } = await get(`/dev/outbox?ref=${s.session}`);
  assert.match(body.messages[0].text, /not sent/);
  assert.equal((await step(s.session, { method: 'email_otp', code: '123456' })).body.error, 'access_denied');
});

test('five wrong answers end the session', async () => {
  const s = await start('alice@example.com');
  for (let i = 0; i < 4; i++) await step(s.session, { method: 'password', password: 'nope' });
  assert.equal((await step(s.session, { method: 'password', password: 'nope' })).body.error, 'invalid_session');
  assert.equal((await step(s.session, { method: 'password', password: 'wonderland' })).body.error, 'invalid_session');
});

test('the outbox only shows messages to whoever holds the flow id', async () => {
  const s = await start('alice@example.com');
  await step(s.session, { method: 'email_otp' });
  assert.equal((await get('/dev/outbox?ref=someone-elses-id')).body.messages.length, 0);
  assert.equal((await get(`/dev/outbox?ref=${s.session}`)).body.messages.length, 1);
});

test('registration: verify the email with a code, then you are signed in', async () => {
  const p = pkce();
  const email = `new-${Date.now()}@example.com`;
  const r = await post('/register', {
    client_id: CLIENT, scope: SCOPE, code_challenge: p.challenge, code_challenge_method: 'S256',
    resource: TOKYO.resource, identifier: email, name: 'New Person', password: 'correct horse',
  });
  assert.equal(r.body.error, 'insufficient_authorization');
  assert.equal(r.body.method, 'verify');

  // Resend works, and only the newest code counts
  const first = await lastCode(r.body.auth_session);
  await post('/authorize-challenge', { auth_session: r.body.auth_session, method: 'resend' });
  const second = await lastCode(r.body.auth_session);
  if (first !== second) {
    const stale = await post('/authorize-challenge', { auth_session: r.body.auth_session, method: 'verify', code: first });
    assert.equal(stale.body.error, 'access_denied');
  }
  const done = await post('/authorize-challenge', { auth_session: r.body.auth_session, method: 'verify', code: second });
  assert.equal(done.status, 200);
  const tokens = await redeem(done.body.authorization_code, p.verifier);
  const profile = await get(`${TOKYO.resource}/api/profile`, tokens.access_token);
  assert.equal(profile.body.display_name, 'New Person');

  // The new account can now sign in with the password it chose
  assert.ok((await loginWithPassword(email, 'correct horse', TOKYO.resource)).access_token);
});

test('registration with a phone number, passwordless: sign in later with an SMS code', async () => {
  const p = pkce();
  const phone = `+4915${String(Date.now()).slice(-8)}`;
  const r = await post('/register', {
    client_id: CLIENT, scope: SCOPE, code_challenge: p.challenge, code_challenge_method: 'S256', identifier: phone, name: 'Pat',
  });
  const done = await post('/authorize-challenge', { auth_session: r.body.auth_session, method: 'verify', code: await lastCode(r.body.auth_session) });
  assert.equal(done.status, 200);
  const s = await start(phone);
  assert.ok(s.body.methods.includes('sms_otp'));
  await step(s.session, { method: 'sms_otp' });
  assert.equal((await step(s.session, { method: 'sms_otp', code: await lastCode(s.session) })).status, 200);
});

test('registering an address that already has an account: same response, owner is told, no code works', async () => {
  const p = pkce();
  const r = await post('/register', {
    client_id: CLIENT, scope: SCOPE, code_challenge: p.challenge, code_challenge_method: 'S256', identifier: 'bob@example.com', name: 'Mallory',
  });
  assert.equal(r.body.error, 'insufficient_authorization'); // indistinguishable from a new sign-up
  const { body } = await get(`/dev/outbox?ref=${r.body.auth_session}`);
  assert.match(body.messages[0].text, /already have one/);
  const tryIt = await post('/authorize-challenge', { auth_session: r.body.auth_session, method: 'verify', code: '123456' });
  assert.equal(tryIt.body.error, 'access_denied');
});

test('single sign-on: one login, a token per service, each service refuses the others\' tokens', async () => {
  const login = await loginWithPassword('alice', 'wonderland', BERLIN.resource);

  // Token exchange (RFC 8693): Berlin token -> Tokyo token, no login
  const tokyo = (await post('/token', {
    grant_type: EXCHANGE, client_id: CLIENT, subject_token: login.access_token, subject_token_type: ACCESS_TOKEN_TYPE, resource: TOKYO.resource,
  })).body;
  assert.equal(tokyo.issued_token_type, ACCESS_TOKEN_TYPE);
  assert.equal(tokyo.refresh_token, undefined); // the app keeps its one refresh token

  assert.equal((await get(`${TOKYO.resource}/api/notes`, tokyo.access_token)).status, 200);
  const wrongService = await get(`${BERLIN.resource}/api/notes`, tokyo.access_token);
  assert.equal(wrongService.status, 401);
  assert.match(wrongService.body.error_description, /services\/tokyo/);
  // and the original /api/* endpoints refuse audience-restricted tokens
  assert.equal((await get(`${BERLIN.resource.replace(/\/services.*/, '')}/api/profile`, login.access_token)).status, 401);

  // Refresh with resource (RFC 8707): the refresh token reaches any service too
  const singapore = await tokenFor(login.refresh_token, SINGAPORE.resource);
  assert.ok(singapore.refresh_token && singapore.refresh_token !== login.refresh_token); // rotated
  assert.equal((await get(`${SINGAPORE.resource}/api/profile`, singapore.access_token)).status, 200);
});

test('profiles and notes are per service', async () => {
  const login = await loginWithPassword('alice', 'wonderland', BERLIN.resource);
  const berlin = login.access_token;
  const tokyo = (await tokenFor(login.refresh_token, TOKYO.resource)).access_token;

  const renamed = await call('PATCH', `${TOKYO.resource}/api/profile`, { form: { display_name: 'Arisu', bio: 'Tokyo edition' }, token: tokyo });
  assert.equal(renamed.body.display_name, 'Arisu');
  assert.equal((await get(`${BERLIN.resource}/api/profile`, berlin)).body.display_name, 'Alice Liddell');

  await post(`${TOKYO.resource}/api/notes`, { text: 'Ramen in Shinjuku' }, tokyo);
  assert.ok((await get(`${TOKYO.resource}/api/notes`, tokyo)).body.notes.includes('Ramen in Shinjuku'));
  assert.ok(!(await get(`${BERLIN.resource}/api/notes`, berlin)).body.notes.includes('Ramen in Shinjuku'));
});

test('account API: needs a token for the account resource; add and verify a phone number', async () => {
  const login = await loginWithPassword('bob', 'builder', BERLIN.resource);
  assert.equal((await get('/account', login.access_token)).status, 401); // a Berlin token is not an account token

  const account = await tokenFor(login.refresh_token, ACCOUNT_RESOURCE);
  assert.equal(account.scope, 'account');
  const me = await get('/account', account.access_token);
  assert.equal(me.body.phone_verified, false);

  const phone = `+4930${String(Date.now()).slice(-7)}`;
  const added = await post('/account/contact', { value: phone }, account.access_token);
  assert.equal((await post('/account/contact/verify', { verification_id: added.body.verification_id, code: '999999' }, account.access_token)).body.error, 'access_denied');
  const verified = await post('/account/contact/verify', { verification_id: added.body.verification_id, code: await lastCode(added.body.verification_id) }, account.access_token);
  assert.equal(verified.body.phone, phone);
  assert.equal(verified.body.phone_verified, true);
  assert.ok((await start('bob@example.com')).body.methods.includes('sms_otp'));
});

test('authenticator app (TOTP): set up, confirm, then it is required after the first factor', async () => {
  // A fresh user, so the other tests' logins aren't affected
  const p = pkce();
  const email = `totp-${Date.now()}@example.com`;
  const r = await post('/register', {
    client_id: CLIENT, scope: SCOPE, code_challenge: p.challenge, code_challenge_method: 'S256',
    resource: ACCOUNT_RESOURCE, identifier: email, name: 'Tess', password: 'swordfish!',
  });
  const done = await post('/authorize-challenge', { auth_session: r.body.auth_session, method: 'verify', code: await lastCode(r.body.auth_session) });
  const account = (await redeem(done.body.authorization_code, p.verifier)).access_token;

  const setup = await post('/account/totp/setup', {}, account);
  assert.match(setup.body.otpauth_uri, /^otpauth:\/\/totp\/OAuth%20Lab%3A/);
  assert.equal((await post('/account/totp/confirm', { code: '000000' }, account)).body.error, 'access_denied');
  // Use the previous time step's code: the next test login uses the current one, and codes can't be reused
  const earlier = totp(setup.body.secret, Date.now() - 30_000);
  assert.equal((await post('/account/totp/confirm', { code: earlier }, account)).body.totp_enabled, true);

  const s = await start(email);
  const afterPassword = await step(s.session, { method: 'password', password: 'swordfish!' });
  assert.equal(afterPassword.body.error, 'insufficient_authorization');
  assert.deepEqual(afterPassword.body.methods, ['totp']);
  // Only the authenticator code is accepted now
  assert.equal((await step(s.session, { method: 'password', password: 'swordfish!' })).body.error, 'invalid_request');
  assert.equal((await step(s.session, { method: 'totp', code: earlier })).body.error, 'access_denied'); // already used
  const ok = await step(s.session, { method: 'totp', code: totp(setup.body.secret) });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.ok(totpStep() > 0);
});

test('revoking the refresh token (sign out) kills every service token of that login', async () => {
  const login = await loginWithPassword('alice', 'wonderland', BERLIN.resource);
  const tokyo = (await post('/token', {
    grant_type: EXCHANGE, client_id: CLIENT, subject_token: login.access_token, subject_token_type: ACCESS_TOKEN_TYPE, resource: TOKYO.resource,
  })).body.access_token;
  await post('/revoke', { client_id: CLIENT, token: login.refresh_token });
  assert.equal((await get(`${TOKYO.resource}/api/notes`, tokyo)).status, 401);
  assert.equal((await tokenFor(login.refresh_token, BERLIN.resource)).error, 'invalid_grant');
});

// A DPoP key and proof, as the iOS and Android apps make them (RFC 9449).
function dpopKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { kty, crv, x, y } = publicKey.export({ format: 'jwk' });
  const b64 = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
  return {
    proof({ method, url, accessToken }) {
      const header = b64({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } });
      const claims = {
        jti: randomUUID(), htm: method, htu: url, iat: Math.floor(Date.now() / 1000),
        ...(accessToken && { ath: createHash('sha256').update(accessToken).digest('base64url') }),
      };
      const input = `${header}.${b64(claims)}`;
      return `${input}.${sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
    },
  };
}

test('the account API takes a DPoP-bound token only with a proof from its key', async () => {
  const s = await start('alice@example.com', ACCOUNT_RESOURCE);
  const { body: done } = await step(s.session, { method: 'password', password: 'wonderland' });
  const key = dpopKey();
  const issued = await fetch(`${AS}/token`, {
    method: 'POST',
    headers: { DPoP: key.proof({ method: 'POST', url: `${AS}/token` }) },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: CLIENT, code: done.authorization_code, code_verifier: s.pkce.verifier }),
  });
  const token = (await issued.json()).access_token;

  const url = `${AS}/account`;
  const withProof = await fetch(url, { headers: { Authorization: `DPoP ${token}`, DPoP: key.proof({ method: 'GET', url, accessToken: token }) } });
  assert.equal(withProof.status, 200);
  assert.equal((await withProof.json()).sub, 'alice');
  assert.equal((await get('/account', token)).status, 401, 'a Bearer copy of a DPoP-bound token is refused');
  assert.equal((await fetch(url, { headers: { Authorization: `DPoP ${token}` } })).status, 401, 'no proof, no access');
  const otherKey = dpopKey();
  const stolen = await fetch(url, { headers: { Authorization: `DPoP ${token}`, DPoP: otherKey.proof({ method: 'GET', url, accessToken: token }) } });
  assert.equal(stolen.status, 401, 'a proof from another key is refused');
});
