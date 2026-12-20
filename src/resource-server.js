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
// ============================================================================
import { serve, sendJson, readJsonOrForm, basicAuthHeader, logger, short } from './shared/http.js';
import { AS_URL, PORTS } from './shared/config.js';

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

export const server = serve('RS', PORTS.RS, async (req, res, url) => {
  switch (`${req.method} ${url.pathname}`) {
    case 'GET /api/profile': {
      const token = await requireToken(req, res, 'profile');
      if (!token) return;
      if (!token.sub) return sendJson(res, 403, { error: 'no_user', error_description: 'This token belongs to a machine client, not a user' });
      return sendJson(res, 200, { sub: token.sub, ...profiles.get(token.sub) });
    }

    case 'GET /api/notes': {
      const token = await requireToken(req, res, 'notes:read');
      if (!token) return;
      if (token.sub) return sendJson(res, 200, { owner: token.sub, notes: notes.get(token.sub) ?? [] });
      // A machine client (client_credentials) acts on its own behalf, not a user's:
      // give it an aggregate report rather than anyone's private notes.
      return sendJson(res, 200, { report: [...notes].map(([user, list]) => ({ user, count: list.length })) });
    }

    case 'POST /api/notes': {
      const token = await requireToken(req, res, 'notes:write');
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

// ---------------------------------------------------------------------------
// Bearer token check (RFC 6750). Returns the token info, or sends an error
// response and returns null.
//
//   no token          -> 401 + WWW-Authenticate: Bearer realm="..."
//   bad/expired token -> 401 + error="invalid_token"         (client: get a new token)
//   missing scope     -> 403 + error="insufficient_scope"    (client: ask user for more)
// ---------------------------------------------------------------------------
async function requireToken(req, res, requiredScope) {
  const where = `${req.method} ${req.url}`;
  const match = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '');
  if (!match) {
    log(`${where} -> 401 no token`);
    sendJson(res, 401, { error: 'unauthorized', error_description: 'Send "Authorization: Bearer <access_token>"' }, {
      'WWW-Authenticate': `Bearer realm="${REALM}"`,
    });
    return null;
  }

  const info = await introspect(match[1]);
  if (!info.active) {
    log(`${where} -> 401 invalid token ${short(match[1])}`);
    sendJson(res, 401, { error: 'invalid_token', error_description: 'Token is invalid, expired or revoked' }, {
      'WWW-Authenticate': `Bearer realm="${REALM}", error="invalid_token", error_description="The access token is invalid or expired"`,
    });
    return null;
  }

  const scopes = info.scope.split(' ');
  if (!scopes.includes(requiredScope)) {
    log(`${where} -> 403 token has [${info.scope}], needs ${requiredScope}`);
    sendJson(res, 403, { error: 'insufficient_scope', error_description: `This endpoint requires scope "${requiredScope}"` }, {
      'WWW-Authenticate': `Bearer realm="${REALM}", error="insufficient_scope", scope="${requiredScope}"`,
    });
    return null;
  }

  log(`${where} -> allowed (sub=${info.sub ?? '(none)'}, client=${info.client_id}, scope=[${info.scope}])`);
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
