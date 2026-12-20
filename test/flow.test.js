// Executable spec of the lab. Each test is a small OAuth fact you can read,
// run (npm test), and break on purpose to see what fails.
import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, randomBytes } from 'node:crypto';

const { server: as } = await import('../src/auth-server.js');
const { server: rs } = await import('../src/resource-server.js');
const { AS_URL: AS, RS_URL: RS, CLIENT_URL } = await import('../src/shared/config.js');

const REDIRECT_URI = `${CLIENT_URL}/callback`;
const basic = (id, secret) => 'Basic ' + Buffer.from(`${id}:${secret}`).toString('base64');
const WEB_APP = basic('demo-web-app', 'demo-web-app-secret');

before(async () => {
  for (const s of [as, rs]) if (!s.listening) await once(s, 'listening');
});
after(() => { as.close(); rs.close(); });

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

// Simulates the user approving the consent screen. Returns the redirect URL.
async function approve({ scope = 'profile notes:read', challenge, redirectUri = REDIRECT_URI, clientId = 'demo-web-app', state = 'xyz' }) {
  const r = await fetch(`${AS}/authorize`, {
    method: 'POST',
    redirect: 'manual',
    body: new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope, state,
      code_challenge: challenge, code_challenge_method: 'S256',
      username: 'alice', password: 'wonderland', decision: 'approve',
    }),
  });
  return { status: r.status, location: r.headers.get('location') && new URL(r.headers.get('location')) };
}

async function token(params, auth = WEB_APP) {
  const r = await fetch(`${AS}/token`, {
    method: 'POST',
    headers: auth ? { Authorization: auth } : {},
    body: new URLSearchParams(params),
  });
  return { status: r.status, body: await r.json() };
}

async function login(scope) {
  const { verifier, challenge } = pkce();
  const { location } = await approve({ scope, challenge });
  const res = await token({ grant_type: 'authorization_code', code: location.searchParams.get('code'), redirect_uri: REDIRECT_URI, code_verifier: verifier });
  return res.body;
}

const api = (path, accessToken) =>
  fetch(RS + path, { headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {} });

test('authorization code + PKCE flow yields a token that works at the API', async () => {
  const { verifier, challenge } = pkce();
  const { status, location } = await approve({ challenge, state: 'abc123' });
  assert.equal(status, 302);
  assert.equal(location.origin + location.pathname, REDIRECT_URI);
  assert.equal(location.searchParams.get('state'), 'abc123', 'state is echoed back unchanged');

  const { status: tokenStatus, body } = await token({
    grant_type: 'authorization_code', code: location.searchParams.get('code'),
    redirect_uri: REDIRECT_URI, code_verifier: verifier,
  });
  assert.equal(tokenStatus, 200);
  assert.equal(body.token_type, 'Bearer');
  assert.ok(body.refresh_token);

  const profile = await api('/api/profile', body.access_token);
  assert.equal(profile.status, 200);
  assert.equal((await profile.json()).sub, 'alice');
});

test('an authorization code can only be used once', async () => {
  const { verifier, challenge } = pkce();
  const { location } = await approve({ challenge });
  const params = { grant_type: 'authorization_code', code: location.searchParams.get('code'), redirect_uri: REDIRECT_URI, code_verifier: verifier };
  assert.equal((await token(params)).status, 200);
  const second = await token(params);
  assert.equal(second.status, 400);
  assert.equal(second.body.error, 'invalid_grant');
});

test('a stolen code is useless without the PKCE code_verifier', async () => {
  const { challenge } = pkce();
  const { location } = await approve({ challenge });
  const res = await token({ grant_type: 'authorization_code', code: location.searchParams.get('code'), redirect_uri: REDIRECT_URI, code_verifier: pkce().verifier });
  assert.equal(res.body.error, 'invalid_grant');
});

test('a public client authenticates with PKCE alone (no secret)', async () => {
  const { verifier, challenge } = pkce();
  const redirectUri = 'http://localhost:8081/callback';
  const { location } = await approve({ clientId: 'demo-public-app', redirectUri, challenge });
  const res = await token({ grant_type: 'authorization_code', client_id: 'demo-public-app', code: location.searchParams.get('code'), redirect_uri: redirectUri, code_verifier: verifier }, null);
  assert.equal(res.status, 200);
  assert.equal(res.body.refresh_token, undefined, 'this client was not granted refresh tokens');
});

test('a native app redirect (private-use URI scheme) works like any other', async () => {
  const { verifier, challenge } = pkce();
  const redirectUri = 'com.oauthlab.demo:/callback';
  const { location } = await approve({ clientId: 'demo-public-app', redirectUri, challenge });
  assert.equal(location.protocol, 'com.oauthlab.demo:');
  const res = await token({ grant_type: 'authorization_code', client_id: 'demo-public-app', code: location.searchParams.get('code'), redirect_uri: redirectUri, code_verifier: verifier }, null);
  assert.equal(res.status, 200);
});

test('an unregistered redirect_uri gets an error page, never a redirect', async () => {
  const r = await fetch(`${AS}/authorize?` + new URLSearchParams({
    response_type: 'code', client_id: 'demo-web-app', redirect_uri: 'https://evil.example/steal',
    scope: 'profile', code_challenge: pkce().challenge, code_challenge_method: 'S256',
  }), { redirect: 'manual' });
  assert.equal(r.status, 400);
  assert.equal(r.headers.get('location'), null);
});

test('errors after redirect_uri is verified go back to the client', async () => {
  const r = await fetch(`${AS}/authorize?` + new URLSearchParams({
    response_type: 'code', client_id: 'demo-web-app', redirect_uri: REDIRECT_URI, scope: 'admin', state: 's1',
    code_challenge: pkce().challenge, code_challenge_method: 'S256',
  }), { redirect: 'manual' });
  assert.equal(r.status, 302);
  const location = new URL(r.headers.get('location'));
  assert.equal(location.searchParams.get('error'), 'invalid_scope');
  assert.equal(location.searchParams.get('state'), 's1');
});

test('resource server: 401 without/with bad token, 403 with too little scope', async () => {
  const none = await api('/api/notes');
  assert.equal(none.status, 401);
  assert.match(none.headers.get('www-authenticate'), /^Bearer realm=/);

  const garbage = await api('/api/notes', 'not-a-real-token');
  assert.equal(garbage.status, 401);
  assert.match(garbage.headers.get('www-authenticate'), /error="invalid_token"/);

  const { access_token } = await login('profile');
  const narrow = await api('/api/notes', access_token);
  assert.equal(narrow.status, 403);
  assert.match(narrow.headers.get('www-authenticate'), /error="insufficient_scope"/);
});

test('refresh tokens rotate: the old one stops working', async () => {
  const { refresh_token } = await login('profile notes:read');
  const first = await token({ grant_type: 'refresh_token', refresh_token });
  assert.equal(first.status, 200);
  assert.notEqual(first.body.refresh_token, refresh_token);

  const replay = await token({ grant_type: 'refresh_token', refresh_token });
  assert.equal(replay.body.error, 'invalid_grant');
});

test('refresh can narrow scope but never widen it', async () => {
  const { refresh_token } = await login('profile notes:read');
  const narrowed = await token({ grant_type: 'refresh_token', refresh_token, scope: 'profile' });
  assert.equal(narrowed.body.scope, 'profile');
  const widened = await token({ grant_type: 'refresh_token', refresh_token: narrowed.body.refresh_token, scope: 'profile notes:write' });
  assert.equal(widened.body.error, 'invalid_scope');
});

test('revoking a refresh token also kills its access tokens', async () => {
  const { access_token, refresh_token } = await login('profile');
  await fetch(`${AS}/revoke`, { method: 'POST', headers: { Authorization: WEB_APP }, body: new URLSearchParams({ token: refresh_token }) });
  assert.equal((await api('/api/profile', access_token)).status, 401);
});

test('client credentials: machine token, no user, no refresh token', async () => {
  const { status, body } = await token({ grant_type: 'client_credentials', scope: 'notes:read' }, basic('report-bot', 'report-bot-secret'));
  assert.equal(status, 200);
  assert.equal(body.refresh_token, undefined);
  const notes = await api('/api/notes', body.access_token);
  assert.ok((await notes.json()).report, 'machine gets an aggregate report, not a user\'s notes');
});

test('wrong client secret -> 401 invalid_client', async () => {
  const res = await token({ grant_type: 'client_credentials' }, basic('report-bot', 'guess'));
  assert.equal(res.status, 401);
  assert.equal(res.body.error, 'invalid_client');
});

test('a client cannot use a grant it is not registered for', async () => {
  const res = await token({ grant_type: 'client_credentials' });
  assert.equal(res.body.error, 'unauthorized_client');
});
