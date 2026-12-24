// ============================================================================
//  AUTHORIZATION SERVER (AS)  —  http://localhost:9000
//
//  Job: authenticate the user, ask for consent, and issue tokens.
//  It is the ONLY party that ever sees the user's password.
//
//  Endpoints
//    GET  /authorize                              RFC 6749 §3.1   (front channel, browser)
//    POST /authorize                              (our login + consent form submit)
//    POST /token                                  RFC 6749 §3.2   (back channel, server-to-server)
//    POST /introspect                             RFC 7662        (resource server asks "is this token valid?")
//    POST /revoke                                 RFC 7009
//    GET  /.well-known/oauth-authorization-server RFC 8414        (discovery metadata)
//    GET  /debug                                  (lab only: peek at every code/token in memory)
//
//  Passkey login for first-party native apps (lesson 10):
//    POST /passkey/register/options               start registering a passkey (WebAuthn "create")
//    POST /passkey/register                       finish: store the passkey's public key
//    POST /authorize-challenge                    draft-ietf-oauth-first-party-apps: login with no browser
//    GET  /.well-known/apple-app-site-association lets the iOS app use this domain for passkeys
//    GET  /.well-known/assetlinks.json            the same, for the Android app
//
//  Native accounts and single sign-on (lesson 11):
//    POST /register                               sign up; verify the email/phone with a code
//    POST /authorize-challenge                    also: password, email code, SMS code, authenticator (TOTP)
//    GET  /services                               the services one login gives access to
//    GET|POST /account/...                        contacts and authenticator setup (needs an "account" token)
//    GET  /dev/outbox?ref=...                     lab stand-in for email and SMS delivery
// ============================================================================
import {
  serve, readForm, sendJson, sendHtml, redirect, randomToken, sha256base64url,
  escapeHtml, parseBasicAuth, safeEqual, page, logger, short,
} from './shared/http.js';
import { verifyDPoPProof, DPoPError } from './shared/dpop.js';
import { createSigningKey, signJwt } from './shared/jwt.js';
import { verifyRegistration, verifyAssertion, WebAuthnError } from './shared/webauthn.js';
import {
  AS_URL, CLIENT_URL, PORTS, DEBUG_PAGE_ENABLED, APPLE_APP_IDS, ANDROID_APPS, SERVICES, ACCOUNT_RESOURCE, OUTBOX_ENABLED,
} from './shared/config.js';
import {
  getUser, saveUser, findUser, createUser, savePasskey, getPasskey, listPasskeys,
  identifierType, normalizeIdentifier, hashPassword, checkPassword, accountView, mask,
  newOtp, otpMatches, OTP_TTL, MAX_ATTEMPTS, deliver, outboxFor,
} from './accounts.js';
import { newTotpSecret, verifyTotp, otpauthUri } from './shared/totp.js';

const log = logger('AS');
const now = () => Math.floor(Date.now() / 1000);

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange'; // RFC 8693
const ACCESS_TOKEN_TTL = Number(process.env.ACCESS_TOKEN_TTL ?? 120); // seconds — short on purpose
const CODE_TTL = 60; // authorization codes should live seconds, not minutes
// Access tokens are signed JWTs (src/shared/jwt.js). Set ACCESS_TOKEN_FORMAT=opaque
// to get the random strings the early lessons describe.
const ACCESS_TOKEN_FORMAT = process.env.ACCESS_TOKEN_FORMAT ?? 'jwt';
const SIGNING_KEY = createSigningKey(); // private key stays in this process; public half goes in the JWKS (step 2)

// ---------------------------------------------------------------------------
// Client registry. In reality a developer registers their app with the AS
// (a developer console) and gets a client_id (+ secret if confidential).
// ---------------------------------------------------------------------------
const clients = new Map(
  [
    {
      id: 'demo-web-app',
      name: 'Demo Web App',
      secret: 'demo-web-app-secret', // confidential client: has a backend that can keep a secret
      redirectUris: [`${CLIENT_URL}/callback`],
      allowedScopes: ['profile', 'notes:read', 'notes:write'],
      grants: ['authorization_code', 'refresh_token'],
    },
    {
      id: 'demo-public-app',
      name: 'Demo Mobile App (public client)',
      secret: null, // public client: a mobile/SPA app can't hide a secret, so it has none. PKCE protects it.
      redirectUris: [
        'http://localhost:8081/callback', // for the curl walkthrough in lesson 03
        'com.oauthlab.demo:/callback', // the iOS app in ios/ (private-use scheme, RFC 8252)
      ],
      allowedScopes: ['profile', 'notes:read'],
      grants: ['authorization_code'],
      // Our own app, published by the same organisation as this AS. Only such
      // apps may log users in natively (/authorize-challenge). A third-party app
      // must use the browser: it should never see your login screen's inputs.
      firstParty: true,
    },
    {
      // The SwiftUI and Compose apps in auth-sample/ (lesson 11): native sign-in and
      // sign-up, one login for several services, refresh tokens kept in the Keychain.
      id: 'lab-auth-app',
      name: 'OAuth Lab Account App',
      secret: null,
      redirectUris: [],
      allowedScopes: ['profile', 'notes:read', 'notes:write', 'account'],
      grants: ['authorization_code', 'refresh_token', TOKEN_EXCHANGE],
      firstParty: true,
    },
    {
      id: 'report-bot',
      name: 'Nightly Report Bot',
      secret: 'report-bot-secret',
      redirectUris: [],
      allowedScopes: ['notes:read'],
      grants: ['client_credentials'], // machine-to-machine, no user involved
    },
    {
      id: 'notes-api',
      name: 'Notes API (resource server)',
      secret: 'notes-api-secret',
      redirectUris: [],
      allowedScopes: [],
      grants: [],
      canIntrospect: true, // only allowed to ask "is this token valid?"
    },
  ].map((c) => [c.id, c]),
);

// The AS owns user *credentials*: see src/accounts.js. (Profile data lives on the resource server.)

const SCOPE_DESCRIPTIONS = {
  profile: 'See your name and email address',
  'notes:read': 'Read your notes',
  'notes:write': 'Create notes on your behalf',
  account: 'Manage your sign-in methods',
};

// ---------------------------------------------------------------------------
// Resources (RFC 8707): what an access token is FOR. Each service is one, and
// so is our own account API. A token carries aud = one resource, and only the
// scopes that make sense there: a token for Notes Tokyo can't change your
// password, and Notes Berlin rejects it outright.
// ---------------------------------------------------------------------------
const isKnownResource = (r) => r === ACCOUNT_RESOURCE || SERVICES.some((s) => s.resource === r);
const RESOURCE_SCOPES = ['profile', 'notes:read', 'notes:write'];
const scopesFor = (resource, scopes) =>
  !resource ? scopes : scopes.filter((s) => (resource === ACCOUNT_RESOURCE ? s === 'account' : RESOURCE_SCOPES.includes(s)));

// ---------------------------------------------------------------------------
// In-memory stores. Restarting the server wipes them (that's fine for a lab).
// ---------------------------------------------------------------------------
const authCodes = new Map(); // code  -> { clientId, userId, redirectUri, scopes, codeChallenge, expiresAt }
const accessTokens = new Map(); // token -> { clientId, userId, scopes, expiresAt, grantId }
const refreshTokens = new Map(); // token -> { clientId, userId, scopes, grantId }
const pendingRegistrations = new Map(); // registration_session -> { userId, challenge, expiresAt }
const authSessions = new Map(); // auth_session -> { clientId, scopes, codeChallenge, challenge, expiresAt }
// grantId ties together every token that descends from ONE user approval,
// across refresh rotations. Useful for revoking a whole "session" at once.

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
export const server = serve('AS', PORTS.AS, async (req, res, url) => {
  if (url.pathname === '/account' || url.pathname.startsWith('/account/')) return accountApi(req, res, url.pathname);
  switch (`${req.method} ${url.pathname}`) {
    case 'GET /': return home(res);
    case 'GET /.well-known/oauth-authorization-server': return metadata(res);
    case 'GET /authorize': return authorizeGet(res, Object.fromEntries(url.searchParams));
    case 'POST /authorize': return authorizePost(res, await readForm(req));
    case 'POST /token': return token(req, res, await readForm(req));
    case 'POST /introspect': return introspect(req, res, await readForm(req));
    case 'POST /revoke': return revoke(req, res, await readForm(req));
    case 'GET /.well-known/apple-app-site-association': return appleAppSiteAssociation(res);
    case 'GET /.well-known/assetlinks.json': return assetLinks(res);
    case 'POST /passkey/register/options': return passkeyRegisterOptions(res, await readForm(req));
    case 'POST /passkey/register': return passkeyRegister(res, await readForm(req));
    case 'POST /authorize-challenge': return authorizeChallenge(res, await readForm(req));
    case 'POST /register': return register(res, await readForm(req));
    case 'GET /services': return sendJson(res, 200, { services: SERVICES, account_resource: ACCOUNT_RESOURCE });
    case 'GET /dev/outbox':
      return OUTBOX_ENABLED ? sendJson(res, 200, { messages: outboxFor(url.searchParams.get('ref')) }) : sendJson(res, 404, { error: 'not_found' });
    case 'GET /debug': return DEBUG_PAGE_ENABLED ? debug(res) : sendJson(res, 404, { error: 'not_found' });
    default: return sendJson(res, 404, { error: 'not_found' });
  }
});

// ============================================================================
//  1. AUTHORIZATION ENDPOINT  (the browser lands here)
// ============================================================================

const parseScope = (s) => (s ?? '').split(' ').filter(Boolean);

// Validation ORDER matters (RFC 6749 §4.1.2.1):
//   - If client_id or redirect_uri is bad we must NOT redirect anywhere,
//     because we can't trust where we'd be sending the user (open redirector,
//     or leaking an error/code to an attacker's site). Show an error page.
//   - Only once redirect_uri is proven to belong to the client may we send
//     errors back to it as ?error=...
function validateAuthorizeRequest(p) {
  const client = clients.get(p.client_id);
  if (!client) return { fatal: `Unknown client_id "${p.client_id ?? ''}"` };

  // Exact string match. No prefixes, no wildcards — see lesson 04.
  if (!client.redirectUris.includes(p.redirect_uri)) {
    return { fatal: `redirect_uri "${p.redirect_uri ?? ''}" is not registered for ${client.id}` };
  }

  // From here on the redirect_uri is trusted, so errors go back to the client.
  const fail = (error, error_description) => ({ error: { error, error_description, state: p.state } });

  if (p.response_type !== 'code') return fail('unsupported_response_type', 'Only response_type=code is supported');
  if (!client.grants.includes('authorization_code')) return fail('unauthorized_client', 'Client may not use the authorization code grant');

  const scopes = parseScope(p.scope);
  if (scopes.length === 0) return fail('invalid_scope', 'Request at least one scope');
  const notAllowed = scopes.filter((s) => !client.allowedScopes.includes(s));
  if (notAllowed.length) return fail('invalid_scope', `Not allowed for this client: ${notAllowed.join(' ')}`);

  // PKCE is mandatory here, as OAuth 2.1 requires. Only S256 — "plain" offers
  // no protection if the authorization request itself leaks. See lesson 03.
  if (!p.code_challenge) return fail('invalid_request', 'code_challenge (PKCE) is required');
  if (p.code_challenge_method !== 'S256') return fail('invalid_request', 'code_challenge_method must be S256');

  return { client, scopes };
}

function redirectWithParams(res, base, params) {
  const url = new URL(base);
  for (const [k, v] of Object.entries(params)) if (v != null && v !== '') url.searchParams.set(k, v);
  log(`redirecting browser -> ${url}`);
  redirect(res, url.toString());
}

function authorizeGet(res, p) {
  log('GET /authorize', JSON.stringify(p));
  const v = validateAuthorizeRequest(p);
  if (v.fatal) return renderFatal(res, v.fatal);
  if (v.error) return redirectWithParams(res, p.redirect_uri, v.error);
  renderConsent(res, p, v.client, v.scopes);
}

async function authorizePost(res, p) {
  // The consent form carries the original request in hidden fields.
  // Hidden fields are user-controlled input: validate EVERYTHING again.
  const v = validateAuthorizeRequest(p);
  if (v.fatal) return renderFatal(res, v.fatal);
  if (v.error) return redirectWithParams(res, p.redirect_uri, v.error);

  if (p.decision !== 'approve') {
    log(`user denied access for ${p.client_id}`);
    return redirectWithParams(res, p.redirect_uri, {
      error: 'access_denied',
      error_description: 'The user denied the request',
      state: p.state,
    });
  }

  const user = await findUser(p.username ?? '');
  if (!user || !checkPassword(user.password, p.password)) {
    log(`failed login for "${p.username}"`);
    return renderConsent(res, p, v.client, v.scopes, 'Invalid username or password');
  }

  // The authorization code: a short-lived, single-use, one-time voucher.
  // We remember everything we'll need to check when it's redeemed.
  const code = randomToken();
  authCodes.set(code, {
    clientId: v.client.id,
    userId: user.id,
    redirectUri: p.redirect_uri,
    scopes: v.scopes,
    codeChallenge: p.code_challenge,
    expiresAt: now() + CODE_TTL,
  });
  log(`issued authorization code ${short(code)} for ${user.id} -> ${v.client.id} [${v.scopes.join(' ')}]`);

  // state is echoed back untouched so the client can match this response
  // to the request it made (CSRF protection on the client side).
  redirectWithParams(res, p.redirect_uri, { code, state: p.state });
}

// ============================================================================
//  2. TOKEN ENDPOINT  (servers call this directly — the browser never does)
// ============================================================================

function oauthError(res, status, error, description, headers = {}) {
  log(`-> ${status} ${error}: ${description}`);
  // Token responses must never be cached (RFC 6749 §5.1)
  sendJson(res, status, { error, error_description: description }, { 'Cache-Control': 'no-store', ...headers });
}

const invalidClient = (res) =>
  oauthError(res, 401, 'invalid_client', 'Client authentication failed', { 'WWW-Authenticate': 'Basic realm="oauth2-lab"' });

// Clients authenticate with HTTP Basic (preferred) or client_id/client_secret in the body.
// Public clients only *identify* themselves (client_id) — they have nothing to prove with.
function authenticateClient(req, p) {
  const basic = parseBasicAuth(req.headers.authorization);
  const id = basic?.id ?? p.client_id;
  const secret = basic?.secret ?? p.client_secret;
  const client = clients.get(id);
  if (!client) return null;
  if (client.secret === null) return client; // public client — PKCE must carry the security
  if (!secret || !safeEqual(client.secret, secret)) return null;
  return client;
}

const grantHandlers = {
  authorization_code: grantAuthorizationCode,
  refresh_token: grantRefreshToken,
  client_credentials: grantClientCredentials,
  [TOKEN_EXCHANGE]: grantTokenExchange,
};

async function token(req, res, p) {
  log(`POST /token grant_type=${p.grant_type}`);
  const client = authenticateClient(req, p);
  if (!client) return invalidClient(res);

  const handler = grantHandlers[p.grant_type];
  if (!handler) return oauthError(res, 400, 'unsupported_grant_type', `Unsupported grant_type "${p.grant_type}"`);
  if (!client.grants.includes(p.grant_type)) {
    return oauthError(res, 400, 'unauthorized_client', `${client.id} is not allowed to use ${p.grant_type}`);
  }

  // DPoP (RFC 9449): if the client sent a proof, the tokens we issue get bound
  // to the proof's key. Without a proof they're ordinary bearer tokens.
  let dpop = null;
  if (req.headers.dpop) {
    try {
      dpop = verifyDPoPProof(req.headers.dpop, { method: 'POST', url: `${AS_URL}/token` });
    } catch (err) {
      if (err instanceof DPoPError) return oauthError(res, 400, 'invalid_dpop_proof', err.message);
      throw err;
    }
    log(`valid DPoP proof from key jkt=${short(dpop.jkt)}`);
  }
  return handler(res, client, p, dpop);
}

// --- grant_type=authorization_code (RFC 6749 §4.1.3 + RFC 7636 §4.6) ---
function grantAuthorizationCode(res, client, p, dpop) {
  const entry = authCodes.get(p.code);
  // Single use: burn the code immediately, even if a check below fails.
  authCodes.delete(p.code);

  if (!entry) return oauthError(res, 400, 'invalid_grant', 'Unknown, expired, or already-used authorization code');
  if (entry.expiresAt < now()) return oauthError(res, 400, 'invalid_grant', 'Authorization code expired');
  if (entry.clientId !== client.id) return oauthError(res, 400, 'invalid_grant', 'Code was issued to a different client');
  // The code is bound to the redirect_uri used to obtain it.
  // (Codes from /authorize-challenge never travelled through a redirect: there,
  // redirectUri is undefined and the request must not send one either.)
  if (entry.redirectUri !== p.redirect_uri) return oauthError(res, 400, 'invalid_grant', 'redirect_uri does not match the authorization request');

  // PKCE: prove you are the same party that started the flow.
  if (!p.code_verifier) return oauthError(res, 400, 'invalid_request', 'code_verifier is required');
  if (sha256base64url(p.code_verifier) !== entry.codeChallenge) {
    return oauthError(res, 400, 'invalid_grant', 'PKCE verification failed: SHA256(code_verifier) != code_challenge');
  }

  log(`code ${short(p.code)} redeemed by ${client.id} (PKCE ok)`);
  const scopes = scopesFor(entry.resource, entry.scopes);
  if (!scopes.length) return oauthError(res, 400, 'invalid_scope', `None of the granted scopes apply to ${entry.resource}`);
  return issueTokens(res, {
    clientId: client.id,
    userId: entry.userId,
    scopes,
    refreshScopes: entry.scopes,
    aud: entry.resource,
    grantId: randomToken(8),
    withRefreshToken: client.grants.includes('refresh_token'),
    jkt: dpop?.jkt,
  });
}

// --- grant_type=refresh_token (RFC 6749 §6) ---
function grantRefreshToken(res, client, p, dpop) {
  const entry = refreshTokens.get(p.refresh_token);
  if (!entry || entry.clientId !== client.id) {
    return oauthError(res, 400, 'invalid_grant', 'Unknown or revoked refresh token');
  }

  // A client may ask for FEWER scopes than originally granted, never more.
  const requested = p.scope ? parseScope(p.scope) : entry.scopes;
  const widened = requested.filter((s) => !entry.scopes.includes(s));
  if (widened.length) return oauthError(res, 400, 'invalid_scope', `Cannot add scopes on refresh: ${widened.join(' ')}`);

  // A refresh token issued with DPoP only works with a proof from the same key,
  // so a stolen refresh token is as useless as a stolen access token.
  if (entry.jkt && dpop?.jkt !== entry.jkt) {
    return oauthError(res, 400, 'invalid_grant', 'Refresh token is DPoP-bound: send a DPoP proof signed by the same key');
  }

  // RFC 8707: the client may ask for a token for a different resource (service),
  // within what the user granted. That's how one login reaches every service.
  if (p.resource && !isKnownResource(p.resource)) return oauthError(res, 400, 'invalid_target', `Unknown resource "${p.resource}"`);
  const aud = p.resource ?? entry.aud;
  const scopes = scopesFor(aud, requested);
  if (!scopes.length) return oauthError(res, 400, 'invalid_scope', `None of the requested scopes apply to ${aud}`);

  // Rotation: every refresh token is single-use. A stolen-and-replayed one
  // will fail (and see lesson 06's exercise on reuse detection).
  refreshTokens.delete(p.refresh_token);
  log(`refresh token ${short(p.refresh_token)} rotated for ${client.id}`);

  return issueTokens(res, {
    clientId: client.id,
    userId: entry.userId,
    scopes,
    refreshScopes: entry.scopes, // the new refresh token keeps the ORIGINAL grant's scope
    aud,
    refreshAud: entry.aud, // …and the original default resource
    grantId: entry.grantId,
    withRefreshToken: true,
    jkt: entry.jkt ?? dpop?.jkt,
  });
}

// --- grant_type=client_credentials (RFC 6749 §4.4) ---
function grantClientCredentials(res, client, p, dpop) {
  const requested = p.scope ? parseScope(p.scope) : client.allowedScopes;
  const notAllowed = requested.filter((s) => !client.allowedScopes.includes(s));
  if (notAllowed.length) return oauthError(res, 400, 'invalid_scope', `Not allowed for this client: ${notAllowed.join(' ')}`);

  // No user, so no refresh token: the client can just ask again with its credentials.
  return issueTokens(res, { clientId: client.id, userId: null, scopes: requested, grantId: randomToken(8), withRefreshToken: false, jkt: dpop?.jkt });
}

// --- grant_type=urn:ietf:params:oauth:grant-type:token-exchange (RFC 8693) ---
// "I hold a token for Notes Berlin; give me one for Notes Tokyo, for the same
// user." The single sign-on hop: no login, no new consent, as long as the target
// is within what the user granted to this app.
function grantTokenExchange(res, client, p) {
  const types = {
    'urn:ietf:params:oauth:token-type:access_token': accessTokens,
    'urn:ietf:params:oauth:token-type:refresh_token': refreshTokens,
  };
  const store = types[p.subject_token_type];
  if (!store) return oauthError(res, 400, 'invalid_request', 'subject_token_type must be an access_token or refresh_token type URI');
  const subject = store.get(p.subject_token);
  if (!subject || subject.expiresAt < now() || subject.clientId !== client.id || !subject.userId) {
    return oauthError(res, 400, 'invalid_grant', 'subject_token is invalid, expired, or not this client\'s user token');
  }
  const target = p.resource ?? p.audience;
  if (!target || !isKnownResource(target)) return oauthError(res, 400, 'invalid_target', `resource must be one of the lab's resources (got "${target ?? ''}")`);

  // The exchanged token may carry any scope of the original GRANT that fits the
  // target, not just the subject token's own (a Berlin token has no "account" scope).
  const grantScopes = subject.grantScopes ?? subject.scopes;
  const requested = p.scope ? parseScope(p.scope) : grantScopes;
  const widened = requested.filter((s) => !grantScopes.includes(s));
  if (widened.length) return oauthError(res, 400, 'invalid_scope', `Not part of the user's grant: ${widened.join(' ')}`);
  const scopes = scopesFor(target, requested);
  if (!scopes.length) return oauthError(res, 400, 'invalid_scope', `None of the requested scopes apply to ${target}`);

  log(`token exchange for ${subject.userId}: ${subject.aud ?? '(no aud)'} -> ${target}`);
  return issueTokens(res, {
    clientId: client.id,
    userId: subject.userId,
    scopes,
    refreshScopes: grantScopes,
    grantId: subject.grantId, // same grant: revoking the login revokes this token too
    withRefreshToken: false, // the app keeps using its one refresh token: the SSO session
    aud: target,
    extra: { issued_token_type: 'urn:ietf:params:oauth:token-type:access_token' },
  });
}

function issueTokens(res, { clientId, userId, scopes, refreshScopes = scopes, grantId, withRefreshToken, jkt, aud, refreshAud = aud, extra = {} }) {
  const issuedAt = now();
  const expiresAt = issuedAt + ACCESS_TOKEN_TTL;
  // The record below is the source of truth for introspection and revocation.
  // jkt = thumbprint of the client's DPoP key. Set = sender-constrained token, unset = plain bearer token.
  // aud = the one resource this token is for (RFC 8707). grantScopes = everything the user granted.
  const record = { clientId, userId, scopes, grantScopes: refreshScopes, expiresAt, grantId, jkt, aud };
  let accessToken;
  if (ACCESS_TOKEN_FORMAT === 'opaque') {
    // Opaque: a random string that means nothing on its own. Only introspection can say what it means.
    accessToken = randomToken();
  } else {
    // JWT (RFC 9068): the claims travel inside the token, signed by the AS.
    accessToken = signJwt({
      iss: AS_URL,
      client_id: clientId,
      ...(userId && { sub: userId }),
      ...(aud && { aud }),
      scope: scopes.join(' '),
      iat: issuedAt,
      exp: expiresAt,
      jti: randomToken(16), // unique ID for this token (used for revocation in step 5 or later)
      ...(jkt && { cnf: { jkt } }), // DPoP binding travels in the token too
    }, SIGNING_KEY);
  }
  accessTokens.set(accessToken, record);

  const body = {
    ...extra,
    access_token: accessToken,
    token_type: jkt ? 'DPoP' : 'Bearer',
    expires_in: ACCESS_TOKEN_TTL,
    scope: scopes.join(' '),
  };
  if (withRefreshToken) {
    const refreshToken = randomToken();
    refreshTokens.set(refreshToken, { clientId, userId, scopes: refreshScopes, grantId, jkt, aud: refreshAud });
    body.refresh_token = refreshToken;
  }
  log(`issued ${body.token_type} access token ${short(accessToken)} to ${clientId} for ${userId ?? '(no user)'} [${body.scope}]${aud ? ` aud=${aud}` : ''}${jkt ? ` bound to jkt=${short(jkt)}` : ''}`);
  sendJson(res, 200, body, { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
}

// ============================================================================
//  3. INTROSPECTION  (RFC 7662) — the resource server asks about a token
// ============================================================================
async function introspect(req, res, p) {
  const caller = authenticateClient(req, p);
  if (!caller?.canIntrospect) return invalidClient(res);

  const t = accessTokens.get(p.token);
  if (!t || t.expiresAt < now()) {
    log(`introspect ${short(p.token)} -> inactive`);
    // Deliberately say nothing else: don't tell callers WHY a token is bad.
    return sendJson(res, 200, { active: false });
  }
  log(`introspect ${short(p.token)} -> active [${t.scopes.join(' ')}]`);
  const owner = t.userId ? await getUser(t.userId) : null;
  sendJson(res, 200, {
    active: true,
    scope: t.scopes.join(' '),
    client_id: t.clientId,
    ...(t.userId && { sub: t.userId }), // "subject" = the user. Absent for machine tokens.
    ...(owner && { name: owner.name }),
    ...(t.aud && { aud: t.aud }), // the resource this token is for: the RS must check it's itself
    exp: t.expiresAt,
    token_type: t.jkt ? 'DPoP' : 'Bearer',
    ...(t.jkt && { cnf: { jkt: t.jkt } }), // "confirmation": the key the caller must prove it holds
  });
}

// ============================================================================
//  4. REVOCATION  (RFC 7009) — client says "I'm done with this token"
// ============================================================================
function revoke(req, res, p) {
  const client = authenticateClient(req, p);
  if (!client) return invalidClient(res);

  const rt = refreshTokens.get(p.token);
  if (rt?.clientId === client.id) {
    refreshTokens.delete(p.token);
    // Revoking a refresh token also kills access tokens from the same grant.
    for (const [token, info] of accessTokens) if (info.grantId === rt.grantId) accessTokens.delete(token);
    log(`revoked refresh token ${short(p.token)} and its access tokens`);
  }
  const at = accessTokens.get(p.token);
  if (at?.clientId === client.id) {
    accessTokens.delete(p.token);
    log(`revoked access token ${short(p.token)}`);
  }
  // Always 200 — even for unknown tokens — so the endpoint can't be used to probe tokens.
  res.writeHead(200).end();
}

// ============================================================================
//  5. PASSKEYS + NATIVE LOGIN  (lesson 10)
//
//  OAuth's normal rule: the user types credentials into the AS's own web page,
//  never into the app. A FIRST-PARTY app (same company as the AS) may log in
//  natively instead — draft-ietf-oauth-first-party-apps defines how:
//
//    app ── POST /authorize-challenge (client_id, scope, PKCE) ──────────► AS
//    app ◄── 400 insufficient_authorization + auth_session + passkey challenge
//    app:    Face ID → the passkey signs the challenge
//    app ── POST /authorize-challenge (auth_session + signed assertion) ─► AS
//    app ◄── 200 { authorization_code }
//    app ── POST /token (code + code_verifier) — the ordinary token request
//
//  No browser, no redirect, no client secret, no password.
// ============================================================================

// Passkeys are scoped to a domain: the "relying party ID". Ours is the AS's hostname.
const RP = {
  id: new URL(AS_URL).hostname,
  // Every origin a passkey response may come from: our own website, and each Android app we vouch for.
  origins: [new URL(AS_URL).origin, ...ANDROID_APPS.map((a) => a.origin)],
  name: 'OAuth Lab',
};
const CHALLENGE_TTL = 120;

// The WebAuthn "user handle": an opaque, stable id for the account, stored in
// the passkey. Same user -> same handle, so re-registering replaces the
// device's old passkey instead of piling up duplicates. Must not contain
// personal data, hence a hash.
const userHandle = (userId) => sha256base64url(`oauth2-lab user:${userId}`).slice(0, 22);

function appleAppSiteAssociation(res) {
  // iOS fetches this before letting an app with the entitlement
  // "webcredentials:<our domain>" create or use passkeys for our domain.
  // That's what stops a random app from asking for YOUR passkeys.
  sendJson(res, 200, { webcredentials: { apps: APPLE_APP_IDS } });
}

// Android's version of apple-app-site-association (Digital Asset Links).
// Credential Manager fetches it to check this app may use our domain's passkeys.
function assetLinks(res) {
  sendJson(res, 200, ANDROID_APPS.map((a) => ({
    relation: ['delegate_permission/common.get_login_creds'],
    target: { namespace: 'android_app', package_name: a.packageName, sha256_cert_fingerprints: [a.fingerprint] },
  })));
}

// --- Registration, step 1: who are you, and here's a challenge ---
// A passkey is added to an account that already exists, so the user proves who
// they are first. Here with the lab password; a real app does this right after
// a normal sign-in, or at sign-up.
async function passkeyRegisterOptions(res, p) {
  const user = await findUser(p.username ?? '');
  if (!user || !checkPassword(user.password, p.password)) {
    return sendJson(res, 401, { error: 'access_denied', error_description: 'Invalid username or password' });
  }
  const session = randomToken(16);
  const challenge = randomToken();
  pendingRegistrations.set(session, { userId: user.id, challenge, expiresAt: now() + CHALLENGE_TTL });
  log(`passkey registration started for ${user.id}, challenge ${short(challenge)}`);
  // The same fields a browser would pass to navigator.credentials.create().
  sendJson(res, 200, {
    registration_session: session,
    challenge,
    rp: { id: RP.id, name: RP.name },
    user: { id: userHandle(user.id), name: user.id },
    pub_key_cred_params: [{ type: 'public-key', alg: -7 }], // ES256
    user_verification: 'required',
    attestation: 'none',
  }, { 'Cache-Control': 'no-store' });
}

// --- Registration, step 2: store the public key ---
async function passkeyRegister(res, p) {
  const pending = pendingRegistrations.get(p.registration_session);
  pendingRegistrations.delete(p.registration_session); // single use, like every challenge
  if (!pending || pending.expiresAt < now()) {
    return sendJson(res, 400, { error: 'invalid_request', error_description: 'Unknown or expired registration_session' });
  }
  let credential;
  try {
    credential = verifyRegistration({
      challenge: pending.challenge,
      rpId: RP.id,
      origins: RP.origins,
      credentialId: p.credential_id,
      clientDataJSON: p.client_data_json,
      attestationObject: p.attestation_object,
    });
  } catch (err) {
    if (!(err instanceof WebAuthnError)) throw err;
    log(`passkey registration rejected: ${err.message}`);
    return sendJson(res, 400, { error: 'invalid_request', error_description: err.message });
  }
  await savePasskey(credential.credentialId, {
    userId: pending.userId,
    publicKeyJwk: credential.publicKeyJwk,
    signCount: credential.signCount,
    createdAt: Date.now(),
  });
  log(`passkey ${short(credential.credentialId)} registered for ${pending.userId} (public key only)`);
  sendJson(res, 200, { registered: true, credential_id: credential.credentialId, user: pending.userId });
}

// --- The Authorization Challenge Endpoint (draft-ietf-oauth-first-party-apps §5) ---
// One auth_session = one sign-in attempt, possibly over several rounds:
//
//   start (client_id, scope, PKCE, [identifier], [resource])
//     → insufficient_authorization: auth_session, methods, passkey challenge
//   password | email_otp | sms_otp (first: ask for a code, then send it) | passkey
//     → [account has an authenticator] insufficient_authorization: methods ["totp"]
//   totp
//     → 200 { authorization_code }
const SESSION_TTL = 600;
const MAX_CODES_SENT = 3;
const DUMMY_HASH = hashPassword('not-a-real-password'); // see checkPasswordOrPretend()

function challengeError(res, status, error, description, extra = {}) {
  log(`-> ${status} ${error}: ${description}`);
  sendJson(res, status, { error, error_description: description, ...extra }, { 'Cache-Control': 'no-store' });
}

// "insufficient_authorization" = not an error really: "I need more from the user".
// The draft leaves the HOW to the AS; the extra fields say what we want next.
const needMore = (res, id, description, extra = {}) =>
  challengeError(res, 400, 'insufficient_authorization', description, { auth_session: id, ...extra });

function authorizeChallenge(res, p) {
  log(`POST /authorize-challenge ${p.auth_session ? `auth_session=${short(p.auth_session)} method=${p.method ?? (p.credential_id ? 'passkey' : '?')}` : `client_id=${p.client_id}`}`);
  return p.auth_session ? continueChallenge(res, p) : startChallenge(res, p);
}

// Checks shared by /authorize-challenge and /register: the same as /authorize,
// minus redirect_uri. Returns a new session, or sends an error and returns null.
function openSession(res, p) {
  const client = clients.get(p.client_id);
  if (!client) return challengeError(res, 401, 'invalid_client', `Unknown client_id "${p.client_id ?? ''}"`), null;
  if (!client.firstParty) {
    // The draft's escape hatch: "go use the browser". Third-party apps always get this.
    return challengeError(res, 400, 'redirect_to_web', `${client.id} is not a first-party app; use ${AS_URL}/authorize`), null;
  }
  const scopes = parseScope(p.scope);
  const notAllowed = scopes.filter((s) => !client.allowedScopes.includes(s));
  if (scopes.length === 0 || notAllowed.length) {
    return challengeError(res, 400, 'invalid_scope', `Not allowed for this client: ${notAllowed.join(' ') || '(no scope)'}`), null;
  }
  // PKCE still matters: it ties the code we hand out to the app that asked.
  if (!p.code_challenge || p.code_challenge_method !== 'S256') {
    return challengeError(res, 400, 'invalid_request', 'code_challenge with code_challenge_method=S256 is required'), null;
  }
  // RFC 8707: which service the first access token is for.
  if (p.resource && !isKnownResource(p.resource)) return challengeError(res, 400, 'invalid_target', `Unknown resource "${p.resource}"`), null;
  return {
    clientId: client.id,
    scopes,
    codeChallenge: p.code_challenge,
    resource: p.resource,
    challenge: randomToken(), // for a passkey
    expiresAt: now() + SESSION_TTL,
    attempts: 0,
    codesSent: 0,
    stage: 'first',
  };
}

// Round 1: the app says what it wants and, optionally, who the user is.
async function startChallenge(res, p) {
  const session = openSession(res, p);
  if (!session) return;
  const id = randomToken(16);
  const extra = { passkey: { challenge: session.challenge, rp_id: RP.id, user_verification: 'required', timeout: CHALLENGE_TTL * 1000 } };
  if (p.identifier !== undefined) {
    session.identifierType = identifierType(p.identifier);
    if (!session.identifierType) {
      return challengeError(res, 400, 'invalid_request', 'identifier must be an email address, a phone number in +E.164 form (e.g. +4915112345678), or a username');
    }
    session.identifier = normalizeIdentifier(p.identifier);
    session.userId = (await findUser(p.identifier))?.id ?? null;
    extra.methods = await firstFactorMethods(session);
  }
  authSessions.set(id, session);
  log(`auth_session ${short(id)} opened for ${session.clientId}${session.identifier ? ` (${session.identifier})` : ''}`);
  needMore(res, id, session.identifier ? 'Choose how to sign in' : 'Sign the challenge with a passkey', extra);
}

// Which first factors to offer. For an UNKNOWN account we answer as if it
// existed (based on the identifier's type), so this endpoint can't be used to
// test who has an account here ("account enumeration").
// Trade-off: for a known account we offer only what it has (e.g. no SMS code
// without a verified phone), which is friendlier and leaks a little.
async function firstFactorMethods(session) {
  const user = await getUser(session.userId);
  if (!user) return { email: ['password', 'email_otp'], phone: ['password', 'sms_otp'], username: ['password'] }[session.identifierType];
  return ['password', user.emailVerified && 'email_otp', user.phoneVerified && 'sms_otp'].filter(Boolean);
}

// Later rounds.
async function continueChallenge(res, p) {
  const id = p.auth_session;
  const session = authSessions.get(id);
  if (!session || session.expiresAt < now()) {
    authSessions.delete(id);
    return challengeError(res, 400, 'invalid_session', 'Unknown, used or expired auth_session; start again');
  }
  if (p.client_id && p.client_id !== session.clientId) {
    return challengeError(res, 400, 'invalid_session', 'auth_session belongs to another client');
  }
  if (p.credential_id) {
    authSessions.delete(id); // one attempt per passkey challenge: a replayed assertion finds nothing
    return finishPasskey(res, id, session, p);
  }
  return session.registration ? continueRegistration(res, id, session, p) : continueLogin(res, id, session, p);
}

async function continueLogin(res, id, session, p) {
  const method = p.method;
  if (session.stage === 'totp' && method !== 'totp') {
    return challengeError(res, 400, 'invalid_request', 'Next step: the code from your authenticator app (method=totp)', { auth_session: id, methods: ['totp'] });
  }
  if (session.stage === 'first') {
    const offered = session.identifier ? await firstFactorMethods(session) : [];
    if (!offered.includes(method)) {
      return challengeError(res, 400, 'invalid_request', session.identifier
        ? `method must be one of: ${offered.join(', ')}`
        : 'Start again with an identifier (email, phone or username) to use a password or a code', { auth_session: id });
    }
  }
  const user = (await getUser(session.userId)) ?? null;

  // Codes: the first call (no code) sends one, the second checks it.
  if ((method === 'email_otp' || method === 'sms_otp') && !p.code) return sendLoginCode(res, id, session, user, method);

  if (!checkFactor(session, user, method, p)) return wrongAnswer(res, id, session);
  if (method === 'totp') await saveUser(user); // remembers lastStep, so a code can't be replayed

  // Second factor: an account with an authenticator app needs its code too.
  if (session.stage === 'first' && user.totp?.enabled) {
    session.stage = 'totp';
    session.attempts = 0;
    log(`auth_session ${short(id)}: ${method} ok for ${user.id}, authenticator code required`);
    return needMore(res, id, 'Enter the 6-digit code from your authenticator app', { methods: ['totp'] });
  }
  completeSession(res, id, session, user.id, method);
}

function checkFactor(session, user, method, p) {
  switch (method) {
    case 'password':
      return checkPasswordOrPretend(user, p.password);
    case 'email_otp':
    case 'sms_otp': {
      const otp = session.otp;
      return Boolean(user) && otp?.method === method && otp.expiresAt >= now() && otpMatches(otp.code, p.code);
    }
    case 'totp': {
      const step = verifyTotp(user.totp.secret, p.code, { lastStep: user.totp.lastStep });
      if (step === null) return false;
      user.totp.lastStep = step; // this code can't be used again
      return true;
    }
    default:
      return false;
  }
}

// Do the same (slow) scrypt work whether or not the account exists, so the
// response time doesn't reveal which accounts are real.
function checkPasswordOrPretend(user, password) {
  if (user?.password) return checkPassword(user.password, password);
  checkPassword(DUMMY_HASH, password ?? '');
  return false;
}

function sendLoginCode(res, id, session, user, method) {
  if (++session.codesSent > MAX_CODES_SENT) {
    return challengeError(res, 400, 'invalid_request', 'Too many codes sent: start again later', { auth_session: id });
  }
  const channel = method === 'email_otp' ? 'email' : 'sms';
  const to = channel === 'email' ? user?.emailVerified && user.email : user?.phoneVerified && user.phone;
  const code = newOtp();
  // No account (or no verified address): nothing is sent, but the response looks
  // exactly the same, and no code will ever be accepted.
  session.otp = { method, code: to ? code : null, expiresAt: now() + OTP_TTL };
  deliver({
    ref: id,
    channel,
    to: to || null,
    text: to
      ? `Your OAuth Lab sign-in code is ${code}. It expires in 5 minutes. Never share it.`
      : `(not sent: no account with a verified ${channel === 'email' ? 'email address' : 'phone number'} for "${session.identifier}")`,
  });
  const shownTo = to || (session.identifierType === (channel === 'email' ? 'email' : 'phone') ? session.identifier : '');
  return needMore(res, id, `Enter the code we sent${shownTo ? ` to ${mask(shownTo)}` : ''}`, {
    method,
    sent_to: mask(shownTo),
    code_length: 6,
    expires_in: OTP_TTL,
  });
}

function wrongAnswer(res, id, session) {
  session.attempts += 1;
  if (session.attempts >= MAX_ATTEMPTS) {
    authSessions.delete(id);
    return challengeError(res, 400, 'invalid_session', 'Too many wrong attempts: start again');
  }
  // One message for every failure: it doesn't say whether the account exists.
  challengeError(res, 400, 'access_denied', 'Wrong password or code', {
    auth_session: id,
    attempts_left: MAX_ATTEMPTS - session.attempts,
  });
}

async function finishPasskey(res, id, session, p) {
  const stored = await getPasskey(p.credential_id);
  if (!stored) {
    return challengeError(res, 400, 'access_denied',
      'No passkey with this id is registered here. Register one first (passkey registration).');
  }
  try {
    const { signCount } = verifyAssertion({
      challenge: session.challenge,
      rpId: RP.id,
      origins: RP.origins,
      stored,
      clientDataJSON: p.client_data_json,
      authenticatorData: p.authenticator_data,
      signature: p.signature,
    });
    await savePasskey(p.credential_id, { ...stored, signCount });
  } catch (err) {
    if (!(err instanceof WebAuthnError)) throw err;
    return challengeError(res, 400, 'access_denied', `Passkey check failed: ${err.message}`);
  }
  // The passkey's user handle, if sent, must agree with the account we stored.
  if (p.user_handle && p.user_handle !== userHandle(stored.userId)) {
    return challengeError(res, 400, 'access_denied', 'user_handle does not match the passkey');
  }
  // A passkey is already two factors (the device + Face ID), so no authenticator code.
  completeSession(res, id, session, stored.userId, `passkey ${short(p.credential_id)}`);
}

// Same kind of code /authorize issues, delivered in a response body instead of a
// redirect. The token request that follows is the ordinary one.
function completeSession(res, id, session, userId, how) {
  authSessions.delete(id);
  const code = randomToken();
  authCodes.set(code, {
    clientId: session.clientId,
    userId,
    redirectUri: undefined,
    scopes: session.scopes,
    codeChallenge: session.codeChallenge,
    resource: session.resource,
    expiresAt: now() + CODE_TTL,
  });
  log(`${how} verified: ${userId}; issued code ${short(code)} -> ${session.clientId}`);
  sendJson(res, 200, { authorization_code: code }, { 'Cache-Control': 'no-store' });
}

// --- POST /register: native sign-up, proving the email or phone is yours ---
// Same auth_session mechanics: start → code sent → verify → authorization_code.
// The account only exists once the code is verified, so nobody can sign up with
// an address they don't control.
async function register(res, p) {
  log(`POST /register identifier=${p.identifier ?? ''}`);
  const session = openSession(res, p);
  if (!session) return;
  const type = identifierType(p.identifier);
  if (type !== 'email' && type !== 'phone') {
    return challengeError(res, 400, 'invalid_request', 'identifier must be an email address or a phone number in +E.164 form (e.g. +4915112345678)');
  }
  const name = (p.name ?? '').trim();
  if (!name || name.length > 60) return challengeError(res, 400, 'invalid_request', 'name must be 1–60 characters');
  if (p.password && p.password.length < 8) {
    return challengeError(res, 400, 'invalid_request', 'password must be at least 8 characters, or leave it out for a passwordless account');
  }
  const identifier = normalizeIdentifier(p.identifier);
  session.registration = {
    type,
    identifier,
    name,
    passwordHash: p.password ? hashPassword(p.password) : null, // hashed right away: never kept in clear
    existing: Boolean(await findUser(identifier)),
  };
  const id = randomToken(16);
  authSessions.set(id, session);
  return sendVerificationCode(res, id, session);
}

async function sendVerificationCode(res, id, session) {
  if (++session.codesSent > MAX_CODES_SENT) {
    return challengeError(res, 400, 'invalid_request', 'Too many codes sent: start again later', { auth_session: id });
  }
  const r = session.registration;
  const channel = r.type === 'email' ? 'email' : 'sms';
  const code = newOtp();
  // Already registered? Tell the OWNER of the address, and give the requester a
  // response identical to a new sign-up: no code will work. No enumeration.
  session.otp = { method: 'verify', code: r.existing ? null : code, expiresAt: now() + OTP_TTL };
  deliver({
    ref: id,
    channel,
    to: r.identifier,
    text: r.existing
      ? 'Someone tried to create an OAuth Lab account with this address. You already have one: sign in instead. If this wasn\'t you, ignore this message.'
      : `Your OAuth Lab verification code is ${code}. It expires in 5 minutes.`,
  });
  needMore(res, id, `Enter the code we sent to ${mask(r.identifier)}`, {
    method: 'verify',
    channel,
    sent_to: mask(r.identifier),
    code_length: 6,
    expires_in: OTP_TTL,
  });
}

async function continueRegistration(res, id, session, p) {
  if (p.method === 'resend') return sendVerificationCode(res, id, session);
  if (p.method !== 'verify') return challengeError(res, 400, 'invalid_request', 'method must be "verify" or "resend"', { auth_session: id });
  const otp = session.otp;
  if (!(otp?.expiresAt >= now() && otpMatches(otp.code, p.code))) return wrongAnswer(res, id, session);
  const r = session.registration;
  const user = await createUser({ name: r.name, passwordHash: r.passwordHash, [r.type]: r.identifier });
  completeSession(res, id, session, user.id, `sign-up with verified ${r.type}`);
}

// ============================================================================
//  6. ACCOUNT API  (lesson 11) — the AS's own resource, at ACCOUNT_RESOURCE
//
//  Needs an access token issued FOR this resource (aud = ${AS_URL}/account)
//  with scope "account". A token for a notes service is refused here.
// ============================================================================
const pendingContacts = new Map(); // verification_id -> { userId, type, value, code, expiresAt, attempts }

async function accountUser(req, res) {
  // Same two schemes as the Resource Server: Bearer for plain tokens, DPoP for tokens bound to a key.
  const match = /^(Bearer|DPoP)\s+(\S+)$/i.exec(req.headers.authorization ?? '');
  const token = match && accessTokens.get(match[2]);
  const deny = (status, error, description) => {
    log(`${req.method} ${req.url} -> ${status} ${error}`);
    sendJson(res, status, { error, error_description: description }, {
      'WWW-Authenticate': `${match?.[1].toLowerCase() === 'dpop' ? 'DPoP' : 'Bearer'} realm="account", error="${error}", error_description="${description}"`,
    });
    return null;
  };
  if (!token || token.expiresAt < now() || !token.userId) return deny(401, 'invalid_token', 'The access token is invalid or expired');
  if (token.aud !== ACCOUNT_RESOURCE) return deny(401, 'invalid_token', `This token is for ${token.aud ?? 'no particular resource'}, not ${ACCOUNT_RESOURCE}`);
  if (!token.scopes.includes('account')) return deny(403, 'insufficient_scope', 'This endpoint requires scope account');

  // A token bound to a key (cnf.jkt) only works with a fresh proof from that key.
  if (token.jkt) {
    if (match[1].toLowerCase() !== 'dpop') return deny(401, 'invalid_token', 'This token is DPoP-bound: send "Authorization: DPoP <token>" plus a DPoP proof');
    let proof;
    try {
      const path = new URL(req.url, AS_URL).pathname;
      proof = verifyDPoPProof(req.headers.dpop, { method: req.method, url: AS_URL + path, accessToken: match[2] });
    } catch (err) {
      if (err instanceof DPoPError) return deny(401, 'invalid_dpop_proof', err.message);
      throw err;
    }
    if (proof.jkt !== token.jkt) return deny(401, 'invalid_dpop_proof', 'Proof is signed by a different key than the one this token is bound to');
  } else if (match[1].toLowerCase() === 'dpop') {
    return deny(401, 'invalid_token', 'This token is not DPoP-bound: send it with the Bearer scheme');
  }
  return getUser(token.userId);
}

async function accountApi(req, res, path) {
  const user = await accountUser(req, res);
  if (!user) return;
  const p = req.method === 'POST' ? await readForm(req) : {};
  log(`${req.method} ${path} for ${user.id}`);
  const bad = (error, description, extra = {}) => sendJson(res, 400, { error, error_description: description, ...extra });

  switch (`${req.method} ${path}`) {
    case 'GET /account':
      return sendJson(res, 200, accountView(user));

    // Add or change an email address / phone number. It only counts once verified.
    case 'POST /account/contact': {
      const type = identifierType(p.value);
      if (type !== 'email' && type !== 'phone') return bad('invalid_request', 'value must be an email address or a +E.164 phone number');
      const value = normalizeIdentifier(p.value);
      const owner = await findUser(value);
      const taken = Boolean(owner && owner.id !== user.id);
      const id = randomToken(16);
      const code = newOtp();
      pendingContacts.set(id, { userId: user.id, type, value, code: taken ? null : code, expiresAt: now() + OTP_TTL, attempts: 0 });
      deliver({
        ref: id,
        channel: type === 'email' ? 'email' : 'sms',
        to: value,
        text: taken ? 'Someone tried to add this address to another OAuth Lab account. Nothing changed.' : `Your OAuth Lab verification code is ${code}.`,
      });
      return sendJson(res, 200, { verification_id: id, channel: type === 'email' ? 'email' : 'sms', sent_to: mask(value), expires_in: OTP_TTL });
    }

    case 'POST /account/contact/verify': {
      const v = pendingContacts.get(p.verification_id);
      if (!v || v.userId !== user.id || v.expiresAt < now()) return bad('invalid_request', 'Unknown or expired verification_id');
      if (!otpMatches(v.code, p.code)) {
        if (++v.attempts >= MAX_ATTEMPTS) pendingContacts.delete(p.verification_id);
        return bad('access_denied', 'Wrong code', { attempts_left: Math.max(MAX_ATTEMPTS - v.attempts, 0) });
      }
      pendingContacts.delete(p.verification_id);
      if (v.type === 'email') Object.assign(user, { email: v.value, emailVerified: true });
      else Object.assign(user, { phone: v.value, phoneVerified: true });
      await saveUser(user);
      log(`${user.id} verified ${v.type} ${mask(v.value)}`);
      return sendJson(res, 200, accountView(user));
    }

    // Authenticator app: setup → the app scans the secret → confirm with a code.
    // Until confirmed it isn't enabled, so a botched scan can't lock the user out.
    case 'POST /account/totp/setup': {
      if (user.totp?.enabled) return sendJson(res, 409, { error: 'already_enabled', error_description: 'Turn the authenticator off first' });
      const secret = newTotpSecret();
      user.totp = { secret, enabled: false, lastStep: 0 };
      await saveUser(user);
      return sendJson(res, 200, {
        secret,
        otpauth_uri: otpauthUri({ secret, account: user.email ?? user.phone ?? user.id, issuer: 'OAuth Lab' }),
      }, { 'Cache-Control': 'no-store' });
    }

    case 'POST /account/totp/confirm':
    case 'POST /account/totp/disable': {
      const confirming = path.endsWith('confirm');
      if (!user.totp || user.totp.enabled !== !confirming) {
        return bad('invalid_request', confirming ? 'Start with /account/totp/setup' : 'The authenticator is not on');
      }
      const step = verifyTotp(user.totp.secret, p.code, { lastStep: user.totp.lastStep });
      if (step === null) return bad('access_denied', 'Wrong code. Check that the device clock is correct.');
      if (confirming) Object.assign(user.totp, { enabled: true, lastStep: step });
      else user.totp = null;
      await saveUser(user);
      log(`${user.id} ${confirming ? 'enabled' : 'disabled'} the authenticator`);
      return sendJson(res, 200, accountView(user));
    }

    default:
      return sendJson(res, 404, { error: 'not_found' });
  }
}

// ============================================================================
//  Pages
// ============================================================================
const AS_ACCENT = '#6b3fa0';

function renderFatal(res, message) {
  log(`FATAL authorize error (not redirecting): ${message}`);
  sendHtml(res, 400, page({
    title: 'Authorization error',
    accent: AS_ACCENT,
    body: `<header><h1>OAuth Lab Authorization Server</h1><small>${AS_URL}</small></header>
      <div class="card"><p class="error">${escapeHtml(message)}</p>
      <p>Because the client or redirect URI could not be verified, the authorization server
      <b>refuses to redirect you anywhere</b>. Redirecting to an unverified URI would hand
      authorization codes to whoever registered it.</p></div>`,
  }));
}

function renderConsent(res, p, client, scopes, errorMessage) {
  const hidden = ['client_id', 'redirect_uri', 'response_type', 'scope', 'state', 'code_challenge', 'code_challenge_method']
    .map((k) => `<input type="hidden" name="${k}" value="${escapeHtml(p[k])}">`)
    .join('\n');
  sendHtml(res, errorMessage ? 401 : 200, page({
    title: 'Sign in – OAuth Lab',
    accent: AS_ACCENT,
    body: `<header><h1>OAuth Lab Authorization Server</h1>
        <small>${AS_URL} — you are on the <b>authorization server</b>, not on the app.</small></header>
      <div class="card">
        <h2>${escapeHtml(client.name)} wants to access your account</h2>
        <ul>${scopes.map((s) => `<li><code>${escapeHtml(s)}</code> — ${escapeHtml(SCOPE_DESCRIPTIONS[s] ?? s)}</li>`).join('')}</ul>
        <small>Afterwards you'll be sent back to <code>${escapeHtml(p.redirect_uri)}</code></small>
      </div>
      <form method="post" action="/authorize" class="card">
        ${hidden}
        ${errorMessage ? `<p class="error">${escapeHtml(errorMessage)}</p>` : ''}
        <p><label>Username <input type="text" name="username" value="${escapeHtml(p.username ?? 'alice')}"></label></p>
        <p><label>Password <input type="password" name="password" placeholder="wonderland"></label></p>
        <p><small>Demo users: <code>alice / wonderland</code>, <code>bob / builder</code>.
          The app you came from never sees this password — that's the point of OAuth.</small></p>
        <button name="decision" value="approve">Approve</button>
        <button name="decision" value="deny" class="secondary">Deny</button>
      </form>`,
  }));
}

function home(res) {
  const rows = [...clients.values()]
    .map((c) => `<tr><td><code>${c.id}</code></td><td>${c.secret === null ? 'public' : 'confidential'}</td>
      <td>${c.grants.join(', ') || '—'}</td><td>${c.allowedScopes.join(' ') || '—'}</td>
      <td>${c.redirectUris.map(escapeHtml).join('<br>') || '—'}</td></tr>`)
    .join('');
  sendHtml(res, 200, page({
    title: 'OAuth Lab AS',
    accent: AS_ACCENT,
    body: `<header><h1>OAuth Lab Authorization Server</h1><small>${AS_URL}</small></header>
      <ul>
        <li><a href="/.well-known/oauth-authorization-server">Discovery metadata</a> (RFC 8414)</li>
        ${DEBUG_PAGE_ENABLED ? `<li><a href="/debug">/debug</a> — every code and token currently in memory</li>` : ""}
      </ul>
      <h3>Registered clients</h3>
      <table><tr><th>client_id</th><th>type</th><th>grants</th><th>scopes</th><th>redirect URIs</th></tr>${rows}</table>`,
  }));
}

function metadata(res) {
  sendJson(res, 200, {
    issuer: AS_URL,
    authorization_endpoint: `${AS_URL}/authorize`,
    token_endpoint: `${AS_URL}/token`,
    introspection_endpoint: `${AS_URL}/introspect`,
    revocation_endpoint: `${AS_URL}/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: Object.keys(grantHandlers),
    code_challenge_methods_supported: ['S256'],
    dpop_signing_alg_values_supported: ['ES256'],
    authorization_challenge_endpoint: `${AS_URL}/authorize-challenge`, // draft-ietf-oauth-first-party-apps
    lab_registration_endpoint: `${AS_URL}/register`,
    lab_services: SERVICES,
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    scopes_supported: Object.keys(SCOPE_DESCRIPTIONS),
  });
}

async function debug(res) {
  const t = now();
  const passkeyRows = (await listPasskeys()).map((k) => [k.credentialId, k]);
  const ttl = (exp) => (exp > t ? `${exp - t}s` : 'EXPIRED');
  const table = (headers, map, cells) => {
    const rows = [...map].map(([k, v]) => `<tr><td><code>${escapeHtml(short(k))}</code></td>${cells(v).map((c) => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`);
    return `<table><tr>${headers.map((h) => `<th>${h}</th>`).join('')}</tr>${rows.join('') || `<tr><td colspan="${headers.length}"><i>none</i></td></tr>`}</table>`;
  };
  sendHtml(res, 200, page({
    title: 'AS debug',
    accent: AS_ACCENT,
    body: `<header><h1>Authorization Server state</h1><small>Lab-only page. Refresh to update.</small></header>
      <h3>Authorization codes</h3>
      ${table(['code', 'client', 'user', 'scopes', 'expires in'], authCodes, (v) => [v.clientId, v.userId, v.scopes.join(' '), ttl(v.expiresAt)])}
      <h3>Access tokens</h3>
      ${table(['token', 'client', 'user', 'scopes', 'expires in', 'grant'], accessTokens, (v) => [v.clientId, v.userId ?? '(none)', v.scopes.join(' '), ttl(v.expiresAt), v.grantId])}
      <h3>Refresh tokens</h3>
      ${table(['token', 'client', 'user', 'scopes', 'grant'], refreshTokens, (v) => [v.clientId, v.userId, v.scopes.join(' '), v.grantId])}
      <h3>Passkeys (public keys only — the private keys never leave the devices)</h3>
      ${table(['credential id', 'user', 'signCount', 'registered'], passkeyRows, (v) => [v.userId, String(v.signCount), new Date(v.createdAt).toISOString()])}`,
  }));
}
