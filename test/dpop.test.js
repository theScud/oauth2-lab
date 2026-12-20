// DPoP (RFC 9449): tokens bound to a key the client holds.
import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';

// Own ports, so this file can run in parallel with flow.test.js.
process.env.LAB_PORT_OFFSET = '11000';
const { server: as } = await import('../src/auth-server.js');
const { server: rs } = await import('../src/resource-server.js');
const { AS_URL: AS, RS_URL: RS } = await import('../src/shared/config.js');

before(async () => {
  for (const s of [as, rs]) if (!s.listening) await once(s, 'listening');
});
after(() => { as.close(); rs.close(); });

const b64url = (data) => Buffer.from(data).toString('base64url');
const sha256 = (s) => createHash('sha256').update(s).digest('base64url');

function makeKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { kty, crv, x, y } = publicKey.export({ format: 'jwk' });
  return {
    jwk: { kty, crv, x, y },
    proof({ method, url, accessToken, jti = randomUUID(), iat = Math.floor(Date.now() / 1000), jwk = this.jwk }) {
      const header = b64url(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk }));
      const claims = { jti, htm: method, htu: url, iat, ...(accessToken && { ath: sha256(accessToken) }) };
      const input = `${header}.${b64url(JSON.stringify(claims))}`;
      return `${input}.${b64url(sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`;
    },
  };
}

// Public-client login (code + PKCE), with a DPoP proof on the token request.
async function dpopLogin(key) {
  const verifier = randomBytes(32).toString('base64url');
  const redirectUri = 'com.oauthlab.demo:/callback';
  const consent = await fetch(`${AS}/authorize`, {
    method: 'POST',
    redirect: 'manual',
    body: new URLSearchParams({
      response_type: 'code', client_id: 'demo-public-app', redirect_uri: redirectUri, scope: 'profile notes:read',
      code_challenge: sha256(verifier), code_challenge_method: 'S256', username: 'alice', password: 'wonderland', decision: 'approve',
    }),
  });
  const code = new URL(consent.headers.get('location')).searchParams.get('code');
  const r = await fetch(`${AS}/token`, {
    method: 'POST',
    headers: { DPoP: key.proof({ method: 'POST', url: `${AS}/token` }) },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'demo-public-app', code, redirect_uri: redirectUri, code_verifier: verifier }),
  });
  return { status: r.status, body: await r.json() };
}

const getProfile = (headers) => fetch(`${RS}/api/profile`, { headers });

test('a DPoP proof at /token yields a DPoP-bound token that works with a fresh proof', async () => {
  const key = makeKey();
  const { status, body } = await dpopLogin(key);
  assert.equal(status, 200);
  assert.equal(body.token_type, 'DPoP');

  const ok = await getProfile({
    Authorization: `DPoP ${body.access_token}`,
    DPoP: key.proof({ method: 'GET', url: `${RS}/api/profile`, accessToken: body.access_token }),
  });
  assert.equal(ok.status, 200);
});

test('introspection reports the key binding as cnf.jkt', async () => {
  const key = makeKey();
  const { body } = await dpopLogin(key);
  const r = await fetch(`${AS}/introspect`, {
    method: 'POST',
    headers: { Authorization: 'Basic ' + Buffer.from('notes-api:notes-api-secret').toString('base64') },
    body: new URLSearchParams({ token: body.access_token }),
  });
  const info = await r.json();
  const { crv, kty, x, y } = key.jwk;
  assert.equal(info.cnf.jkt, sha256(JSON.stringify({ crv, kty, x, y })));
});

test('a stolen DPoP token is useless with the thief\'s own key', async () => {
  const { body } = await dpopLogin(makeKey());
  const thief = makeKey();
  const r = await getProfile({
    Authorization: `DPoP ${body.access_token}`,
    DPoP: thief.proof({ method: 'GET', url: `${RS}/api/profile`, accessToken: body.access_token }),
  });
  assert.equal(r.status, 401);
  assert.match(r.headers.get('www-authenticate'), /^DPoP .*error="invalid_dpop_proof"/);
});

test('a DPoP-bound token cannot be downgraded to Bearer', async () => {
  const { body } = await dpopLogin(makeKey());
  assert.equal((await getProfile({ Authorization: `Bearer ${body.access_token}` })).status, 401);
});

test('each proof works once', async () => {
  const key = makeKey();
  const { body } = await dpopLogin(key);
  const headers = {
    Authorization: `DPoP ${body.access_token}`,
    DPoP: key.proof({ method: 'GET', url: `${RS}/api/profile`, accessToken: body.access_token }),
  };
  assert.equal((await getProfile(headers)).status, 200);
  const replay = await getProfile(headers);
  assert.equal(replay.status, 401);
  assert.match(replay.headers.get('www-authenticate'), /already used/);
});

test('a proof only covers the method, URL and token it names', async () => {
  const key = makeKey();
  const { body } = await dpopLogin(key);
  const token = body.access_token;
  const tries = {
    wrongUrl: key.proof({ method: 'GET', url: `${RS}/api/notes`, accessToken: token }),
    wrongMethod: key.proof({ method: 'POST', url: `${RS}/api/profile`, accessToken: token }),
    noAth: key.proof({ method: 'GET', url: `${RS}/api/profile` }),
    stale: key.proof({ method: 'GET', url: `${RS}/api/profile`, accessToken: token, iat: Math.floor(Date.now() / 1000) - 600 }),
  };
  for (const [name, proof] of Object.entries(tries)) {
    const r = await getProfile({ Authorization: `DPoP ${token}`, DPoP: proof });
    assert.equal(r.status, 401, name);
  }
});

test('a forged proof (key in header does not match the signature) is rejected at /token', async () => {
  const real = makeKey();
  const other = makeKey();
  const r = await fetch(`${AS}/token`, {
    method: 'POST',
    headers: { DPoP: real.proof({ method: 'POST', url: `${AS}/token`, jwk: other.jwk }) },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'demo-public-app', code: 'x' }),
  });
  assert.equal(r.status, 400);
  assert.equal((await r.json()).error, 'invalid_dpop_proof');
});

test('ordinary bearer tokens keep working, and cannot pretend to be DPoP', async () => {
  const basic = 'Basic ' + Buffer.from('report-bot:report-bot-secret').toString('base64');
  const r = await fetch(`${AS}/token`, { method: 'POST', headers: { Authorization: basic }, body: new URLSearchParams({ grant_type: 'client_credentials' }) });
  const { access_token, token_type } = await r.json();
  assert.equal(token_type, 'Bearer');
  assert.equal((await fetch(`${RS}/api/notes`, { headers: { Authorization: `Bearer ${access_token}` } })).status, 200);
  assert.equal((await fetch(`${RS}/api/notes`, { headers: { Authorization: `DPoP ${access_token}` } })).status, 401);
});
