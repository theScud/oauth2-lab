// ============================================================================
//  RESOURCE SERVER (RS)  —  http://localhost:9001   "Notes API"
//
//  Job: hold the user's data and serve it to anyone presenting a valid
//  access token with the right scope. It never sees passwords and never
//  issues tokens — it only CHECKS them (by asking the AS, see introspect()).
//
//  Endpoints                 required scope
//    GET  /api/profile       profile
//    GET  /api/notes         notes:read
//    POST /api/notes         notes:write     body: {"text": "..."}
//
//  Per-service endpoints (lesson 11). Each service only accepts tokens issued
//  FOR it (aud = ${RS_URL}/services/<id>), and keeps its own data per user.
//    GET   /services/<id>/api/profile   profile
//    PATCH /services/<id>/api/profile   profile      body: display_name, bio
//    GET   /services/<id>/api/notes     notes:read
//    POST  /services/<id>/api/notes     notes:write  body: text
// ============================================================================
import { serve, sendJson, readJsonOrForm, basicAuthHeader, logger, short } from './shared/http.js';
import { AS_URL, RS_URL, PORTS, SERVICES } from './shared/config.js';
import { verifyDPoPProof, DPoPError } from './shared/dpop.js';

const log = logger('RS');
const REALM = 'notes-api';

// The RS is itself registered at the AS so it can call /introspect.
const CREDENTIALS = { id: 'notes-api', secret: 'notes-api-secret' };

// The data being protected. Keyed by "sub" (subject = user id from the AS).
const profiles = new Map([
  ['alice', { name: 'Alice Liddell', email: 'alice@example.com' }],
  ['bob', { name: 'Bob the Builder', email: 'bob@example.com' }],
]);
const notes = new Map([
  ['alice', ['Follow the white rabbit', 'Tea party at 6']],
  ['bob', ['Can we fix it?']],
]);

// Per service, per user ("<service>:<sub>"). Same person, different profile and notes in each.
const serviceProfiles = new Map();
const serviceNotes = new Map([
  ['berlin:alice', ['Currywurst at Konnopke\'s', 'Museum Island on Sunday']],
  ['singapore:alice', ['Chicken rice at Maxwell']],
]);

export const server = serve('RS', PORTS.RS, async (req, res, url) => {
  const serviceRoute = /^\/services\/([a-z]+)\/api\/(profile|notes)$/.exec(url.pathname);
  if (serviceRoute) return handleService(req, res, SERVICES.find((s) => s.id === serviceRoute[1]), serviceRoute[2]);

  switch (`${req.method} ${url.pathname}`) {
    case 'GET /api/profile': {
      const token = await requireToken(req, res, 'profile', null);
      if (!token) return;
      if (!token.sub) return sendJson(res, 403, { error: 'no_user', error_description: 'This token belongs to a machine client, not a user' });
      return sendJson(res, 200, { sub: token.sub, ...profiles.get(token.sub) });
    }

    case 'GET /api/notes': {
      const token = await requireToken(req, res, 'notes:read', null);
      if (!token) return;
      if (token.sub) return sendJson(res, 200, { owner: token.sub, notes: notes.get(token.sub) ?? [] });
      // A machine client (client_credentials) acts on its own behalf, not a user's:
      // give it an aggregate report rather than anyone's private notes.
      return sendJson(res, 200, { report: [...notes].map(([user, list]) => ({ user, count: list.length })) });
    }

    case 'POST /api/notes': {
      const token = await requireToken(req, res, 'notes:write', null);
      if (!token) return;
      if (!token.sub) return sendJson(res, 403, { error: 'no_user', error_description: 'Only users have notes' });
      const { text } = await readJsonOrForm(req);
      if (typeof text !== 'string' || !text.trim() || text.length > 200) {
        return sendJson(res, 400, { error: 'invalid_note', error_description: 'text must be 1-200 characters' });
      }
      if (!notes.has(token.sub)) notes.set(token.sub, []);
      notes.get(token.sub).push(text.trim());
      return sendJson(res, 201, { owner: token.sub, notes: notes.get(token.sub) });
    }

    default:
      return sendJson(res, 404, { error: 'not_found' });
  }
});

async function handleService(req, res, service, what) {
  if (!service) return sendJson(res, 404, { error: 'not_found', error_description: 'No such service' });
  const scope = { 'GET profile': 'profile', 'PATCH profile': 'profile', 'GET notes': 'notes:read', 'POST notes': 'notes:write' }[`${req.method} ${what}`];
  if (!scope) return sendJson(res, 405, { error: 'method_not_allowed' });
  const token = await requireToken(req, res, scope, service.resource);
  if (!token) return;
  if (!token.sub) return sendJson(res, 403, { error: 'no_user', error_description: 'Only users have profiles and notes' });

  const key = `${service.id}:${token.sub}`;
  if (!serviceProfiles.has(key)) {
    // First visit to this service: a fresh profile, seeded from the account's name.
    serviceProfiles.set(key, { display_name: token.name ?? token.sub, bio: '', joined: new Date().toISOString() });
  }
  const profile = serviceProfiles.get(key);
  const view = () => ({ service: service.id, service_name: service.name, sub: token.sub, ...profile });

  if (what === 'profile' && req.method === 'GET') return sendJson(res, 200, view());
  if (what === 'profile') {
    const body = await readJsonOrForm(req);
    for (const [field, max] of [['display_name', 40], ['bio', 160]]) {
      if (body[field] === undefined) continue;
      const value = String(body[field]).trim();
      if ((field === 'display_name' && !value) || value.length > max) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: `${field} must be ${field === 'bio' ? '0' : '1'}–${max} characters` });
      }
      profile[field] = value;
    }
    return sendJson(res, 200, view());
  }

  const list = serviceNotes.get(key) ?? [];
  if (req.method === 'GET') return sendJson(res, 200, { service: service.id, owner: token.sub, notes: list });
  const { text } = await readJsonOrForm(req);
  if (typeof text !== 'string' || !text.trim() || text.length > 200) {
    return sendJson(res, 400, { error: 'invalid_note', error_description: 'text must be 1-200 characters' });
  }
  serviceNotes.set(key, [...list, text.trim()]);
  return sendJson(res, 201, { service: service.id, owner: token.sub, notes: serviceNotes.get(key) });
}

// ---------------------------------------------------------------------------
// Token check (RFC 6750 Bearer + RFC 9449 DPoP). Returns the token info, or
// sends an error response and returns null.
//
//   no token                 -> 401 + WWW-Authenticate                (client: get a token)
//   bad/expired token        -> 401 + error="invalid_token"           (client: get a new token)
//   DPoP-bound token without
//     a valid proof           -> 401 + DPoP error="invalid_dpop_proof" (client: sign a proper proof)
//   missing scope            -> 403 + error="insufficient_scope"      (client: ask user for more)
// ---------------------------------------------------------------------------
const challenge = (scheme, error, description) => {
  const params = [`realm="${REALM}"`];
  if (error) params.push(`error="${error}"`);
  if (description) params.push(`error_description="${description.replaceAll('"', "'")}"`);
  if (scheme === 'DPoP') params.push('algs="ES256"');
  return `${scheme} ${params.join(', ')}`;
};

// audience: the resource URI this endpoint belongs to, or null for the original
// /api/* endpoints, which only accept tokens without an audience restriction.
async function requireToken(req, res, requiredScope, audience) {
  const where = `${req.method} ${req.url}`;
  const match = /^(Bearer|DPoP)\s+(\S+)$/i.exec(req.headers.authorization ?? '');
  if (!match) {
    log(`${where} -> 401 no token`);
    sendJson(res, 401, { error: 'unauthorized', error_description: 'Send "Authorization: Bearer <token>" or "Authorization: DPoP <token>" with a DPoP proof' }, {
      'WWW-Authenticate': `${challenge('Bearer')}, ${challenge('DPoP')}`,
    });
    return null;
  }
  const scheme = match[1].toLowerCase() === 'dpop' ? 'DPoP' : 'Bearer';
  const token = match[2];

  const info = await introspect(token);
  if (!info.active) {
    log(`${where} -> 401 invalid token ${short(token)}`);
    sendJson(res, 401, { error: 'invalid_token', error_description: 'Token is invalid, expired or revoked' }, {
      'WWW-Authenticate': challenge(scheme, 'invalid_token', 'The access token is invalid or expired'),
    });
    return null;
  }

  // Audience (RFC 8707 / RFC 7662 "aud"): a token issued for Notes Berlin must not
  // work at Notes Tokyo, even though the same server and the same AS are behind both.
  if ((info.aud ?? null) !== audience) {
    const description = `This token is for ${info.aud ?? 'no particular service'}, not ${audience ?? 'this API'}`;
    log(`${where} -> 401 wrong audience (${info.aud ?? 'none'})`);
    sendJson(res, 401, { error: 'invalid_token', error_description: description }, {
      'WWW-Authenticate': challenge(scheme, 'invalid_token', description),
    });
    return null;
  }

  // DPoP: a token bound to a key (cnf.jkt) is only accepted together with a
  // fresh proof signed by that key. A copied token alone gets nowhere.
  const boundJkt = info.cnf?.jkt;
  if (boundJkt || scheme === 'DPoP') {
    const reject = (error, description) => {
      log(`${where} -> 401 DPoP: ${description}`);
      sendJson(res, 401, { error, error_description: description }, { 'WWW-Authenticate': challenge('DPoP', error, description) });
      return null;
    };
    if (!boundJkt) return reject('invalid_token', 'This token is not DPoP-bound: send it with the Bearer scheme');
    if (scheme !== 'DPoP') return reject('invalid_token', 'This token is DPoP-bound: send "Authorization: DPoP <token>" plus a DPoP proof');

    let proof;
    try {
      const path = new URL(req.url, RS_URL).pathname;
      proof = verifyDPoPProof(req.headers.dpop, { method: req.method, url: RS_URL + path, accessToken: token });
    } catch (err) {
      if (err instanceof DPoPError) return reject('invalid_dpop_proof', err.message);
      throw err;
    }
    if (proof.jkt !== boundJkt) {
      return reject('invalid_dpop_proof', 'Proof is signed by a different key than the one this token is bound to');
    }
  }

  const scopes = info.scope.split(' ');
  if (!scopes.includes(requiredScope)) {
    log(`${where} -> 403 token has [${info.scope}], needs ${requiredScope}`);
    sendJson(res, 403, { error: 'insufficient_scope', error_description: `This endpoint requires scope "${requiredScope}"` }, {
      'WWW-Authenticate': `${challenge(scheme, 'insufficient_scope')}, scope="${requiredScope}"`,
    });
    return null;
  }

  log(`${where} -> allowed (sub=${info.sub ?? '(none)'}, client=${info.client_id}, scope=[${info.scope}]${boundJkt ? ', DPoP ok' : ''})`);
  return info;
}

// Ask the AS what this opaque token means (RFC 7662).
// This is a network round trip on EVERY request — see lesson 05 for the
// trade-offs vs. self-contained JWT access tokens, and the caching exercise.
async function introspect(token) {
  const response = await fetch(`${AS_URL}/introspect`, {
    method: 'POST',
    headers: {
      Authorization: basicAuthHeader(CREDENTIALS.id, CREDENTIALS.secret),
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ token }),
  });
  if (!response.ok) throw new Error(`introspection failed: ${response.status}`);
  return response.json();
}
