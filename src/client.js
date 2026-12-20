// ============================================================================
//  CLIENT  —  http://localhost:8080   "Demo Web App"
//
//  Job: get the user's permission (via the AS) to call the Notes API on their
//  behalf. It never sees the user's password.
//
//  This is a *confidential* client: it has a backend (this file) that keeps
//  the client_secret and the tokens. The browser only holds a session cookie.
//
//  Every OAuth step this app takes is recorded in a per-session "flow log"
//  shown on the home page, so you can watch the protocol happen.
// ============================================================================
import {
  serve, readForm, sendHtml, redirect, randomToken, sha256base64url, escapeHtml,
  parseCookies, basicAuthHeader, page, logger, short,
} from './shared/http.js';
import { AS_URL, RS_URL, CLIENT_URL, PORTS, DEBUG_PAGE_ENABLED } from './shared/config.js';

const log = logger('CLIENT');
const now = () => Math.floor(Date.now() / 1000);

// What we got when we registered our app with the AS.
const CLIENT_ID = 'demo-web-app';
const CLIENT_SECRET = 'demo-web-app-secret';
const REDIRECT_URI = `${CLIENT_URL}/callback`;

// ---------------------------------------------------------------------------
// Sessions: cookie "lab_client_sid" -> server-side session object.
// Tokens live HERE, on the server — never in the browser.
// ---------------------------------------------------------------------------
const sessions = new Map();

function getSession(req, res) {
  const sid = parseCookies(req).lab_client_sid;
  if (sid && sessions.has(sid)) return sessions.get(sid);
  const newSid = randomToken(16);
  const session = { log: [], tokens: null, state: null, codeVerifier: null };
  sessions.set(newSid, session);
  res.setHeader('Set-Cookie', `lab_client_sid=${newSid}; HttpOnly; SameSite=Lax; Path=/${CLIENT_URL.startsWith("https:") ? "; Secure" : ""}`);
  return session;
}

function record(session, title, detail = '') {
  session.log.push({ at: new Date().toLocaleTimeString(), title, detail });
  log(title);
}

const prettyParams = (obj) => Object.entries(obj).map(([k, v]) => `  ${k.padEnd(22)}= ${v}`).join('\n');
const prettyUrl = (url) => `${url.origin}${url.pathname}\n${prettyParams(Object.fromEntries(url.searchParams))}`;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
export const server = serve('CLIENT', PORTS.CLIENT, async (req, res, url) => {
  const session = getSession(req, res);
  switch (`${req.method} ${url.pathname}`) {
    case 'GET /': return home(res, session);
    case 'GET /login': return login(res, session, url);
    case 'GET /callback': return callback(res, session, url);
    case 'GET /call': return callApi(res, session, url.searchParams.get('api'));
    case 'POST /notes': return addNote(res, session, await readForm(req));
    case 'POST /refresh': return refresh(res, session);
    case 'POST /logout': return logout(res, session);
    case 'POST /clear-log': session.log = []; return redirect(res, '/');
    default: return sendHtml(res, 404, 'Not found');
  }
});

// ============================================================================
//  Step 1 — send the browser to the AS (front channel)
// ============================================================================
function login(res, session, url) {
  const scope = url.searchParams.getAll('scope').join(' ');

  // state: random value tying the eventual callback to THIS browser session (CSRF defence).
  session.state = randomToken(16);
  // PKCE: keep the verifier secret on our server, send only its hash (the challenge).
  session.codeVerifier = randomToken(32);
  const codeChallenge = sha256base64url(session.codeVerifier);

  const authUrl = new URL(`${AS_URL}/authorize`);
  authUrl.search = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope,
    state: session.state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
  });

  record(session, 'Step 1 · Redirect the browser to the authorization endpoint (front channel)',
    `Generated and stored in our server-side session (NOT sent anywhere yet):\n` +
    `  state         = ${session.state}\n  code_verifier = ${session.codeVerifier}\n\n` +
    `code_challenge = BASE64URL(SHA256(code_verifier)) = ${codeChallenge}\n\n` +
    `302 redirect to:\n${prettyUrl(authUrl)}`);
  redirect(res, authUrl.toString());
}

// ============================================================================
//  Step 3 — the AS sends the browser back here with ?code=...&state=...
// ============================================================================
async function callback(res, session, url) {
  const p = Object.fromEntries(url.searchParams);
  record(session, 'Step 2 · (on the authorization server — this app never saw it)',
    'The user signed in at the AS and approved or denied the request.\nTheir password went to the AS only.');
  record(session, 'Step 3 · Browser redirected back to /callback (front channel)', prettyParams(p));

  // Check state FIRST — before trusting anything else in this request, errors included.
  if (!session.state || p.state !== session.state) {
    record(session, '⛔ REJECTED: state mismatch — possible CSRF / login-injection attack',
      `expected state = ${session.state ?? '(no login in progress)'}\nreceived state = ${p.state ?? '(none)'}\n\n` +
      'This callback was not triggered by a login THIS browser started. The code is NOT exchanged.');
    session.state = session.codeVerifier = null;
    return redirect(res, '/');
  }

  const codeVerifier = session.codeVerifier;
  session.state = session.codeVerifier = null; // one flow, one use

  if (p.error) {
    record(session, `Authorization failed: ${p.error}`, p.error_description ?? '');
    return redirect(res, '/');
  }

  // ==========================================================================
  //  Step 4 — exchange the code for tokens (back channel: server -> server)
  // ==========================================================================
  await tokenRequest(session, 'Step 4 · Exchange the code for tokens (back channel, server-to-server)', {
    grant_type: 'authorization_code',
    code: p.code,
    redirect_uri: REDIRECT_URI, // must match the one used in step 1
    code_verifier: codeVerifier, // proves we are who started the flow
  });
  redirect(res, '/');
}

async function tokenRequest(session, title, params) {
  record(session, title,
    `POST ${AS_URL}/token\n` +
    `Authorization: Basic base64("${CLIENT_ID}:<client_secret>")\n` +
    `Content-Type: application/x-www-form-urlencoded\n\n${prettyParams(params)}`);

  const response = await fetch(`${AS_URL}/token`, {
    method: 'POST',
    headers: {
      Authorization: basicAuthHeader(CLIENT_ID, CLIENT_SECRET),
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams(params),
  });
  const data = await response.json();
  record(session, `Step 5 · Token endpoint responded ${response.status}`, JSON.stringify(data, null, 2));

  if (response.ok) {
    session.tokens = {
      ...data,
      refresh_token: data.refresh_token ?? session.tokens?.refresh_token,
      expiresAt: now() + data.expires_in,
    };
  }
  return response.ok;
}

// ============================================================================
//  Step 6 — use the access token at the resource server
// ============================================================================
const API_PATHS = { profile: '/api/profile', notes: '/api/notes' };

async function callApi(res, session, api) {
  if (API_PATHS[api]) await apiRequest(session, 'GET', API_PATHS[api]);
  redirect(res, '/');
}

async function addNote(res, session, form) {
  await apiRequest(session, 'POST', '/api/notes', { text: form.text });
  redirect(res, '/');
}

async function apiRequest(session, method, path, jsonBody) {
  const token = session.tokens?.access_token;
  record(session, `Step 6 · API call: ${method} ${RS_URL}${path}`,
    token ? `Authorization: Bearer ${token}` : '(no access token — not logged in)');

  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  if (jsonBody) headers['Content-Type'] = 'application/json';
  const response = await fetch(RS_URL + path, { method, headers, body: jsonBody && JSON.stringify(jsonBody) });

  const wwwAuth = response.headers.get('www-authenticate');
  record(session, `API responded ${response.status}`,
    (wwwAuth ? `WWW-Authenticate: ${wwwAuth}\n\n` : '') + JSON.stringify(await response.json(), null, 2));
  // EXERCISE (lesson 06): on a 401 with error="invalid_token", refresh the
  // access token automatically and retry the request once.
}

// ============================================================================
//  Refresh & logout
// ============================================================================
async function refresh(res, session) {
  if (session.tokens?.refresh_token) {
    await tokenRequest(session, 'Refresh · Trade the refresh token for a new access token (back channel)', {
      grant_type: 'refresh_token',
      refresh_token: session.tokens.refresh_token,
    });
  }
  redirect(res, '/');
}

async function logout(res, session) {
  const refreshToken = session.tokens?.refresh_token;
  if (refreshToken) {
    const response = await fetch(`${AS_URL}/revoke`, {
      method: 'POST',
      headers: {
        Authorization: basicAuthHeader(CLIENT_ID, CLIENT_SECRET),
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ token: refreshToken, token_type_hint: 'refresh_token' }),
    });
    record(session, `Logout · Revoked refresh token at the AS (${response.status})`,
      `POST ${AS_URL}/revoke\n  token = ${refreshToken}\n\nThe AS also killed access tokens from the same grant.`);
  }
  session.tokens = null;
  redirect(res, '/');
}

// ============================================================================
//  Home page
// ============================================================================
function home(res, session) {
  const t = session.tokens;
  const scopeBox = (s, checked) =>
    `<label><input type="checkbox" name="scope" value="${s}" ${checked ? 'checked' : ''}> <code>${s}</code></label>&nbsp; `;

  const loggedOut = `
    <form action="/login" class="card">
      <h3>Not connected</h3>
      <p>Pick the scopes (permissions) to ask for:</p>
      <p>${scopeBox('profile', true)}${scopeBox('notes:read', true)}${scopeBox('notes:write', false)}${scopeBox('admin', false)}</p>
      <button>Log in with OAuth Lab</button>
    </form>`;

  const expiresIn = t ? t.expiresAt - now() : 0;
  const loggedIn = t && `
    <div class="card">
      <h3>Connected ✅</h3>
      <p><small>Shown in full for learning. A real app never displays tokens.</small></p>
      <table>
        <tr><th>access_token</th><td><code>${escapeHtml(t.access_token)}</code></td></tr>
        <tr><th>scope (granted)</th><td><code>${escapeHtml(t.scope)}</code></td></tr>
        <tr><th>expires</th><td>${expiresIn > 0 ? `in ${expiresIn}s` : '<span class="error">EXPIRED — try an API call, then Refresh</span>'}</td></tr>
        <tr><th>refresh_token</th><td>${t.refresh_token
          ? `<details><summary><code>${escapeHtml(short(t.refresh_token))}</code> (click to reveal)</summary><code>${escapeHtml(t.refresh_token)}</code></details>`
          : '(none)'}</td></tr>
      </table>
      <p>
        <a href="/call?api=profile"><button>GET /api/profile</button></a>
        <a href="/call?api=notes"><button>GET /api/notes</button></a>
      </p>
      <form method="post" action="/notes"><input type="text" name="text" placeholder="New note"> <button>POST /api/notes</button></form>
      <p>
        <form method="post" action="/refresh" class="inline"><button>Refresh token</button></form>
        <form method="post" action="/logout" class="inline"><button class="secondary">Log out (revoke)</button></form>
      </p>
    </div>`;

  const logItems = session.log
    .map((e) => `<li><b>${escapeHtml(e.title)}</b> <small>${e.at}</small>${e.detail ? `<pre>${escapeHtml(e.detail)}</pre>` : ''}</li>`)
    .join('');

  sendHtml(res, 200, page({
    title: 'Demo Web App',
    accent: '#d9730d',
    body: `
      <header><h1>Demo Web App</h1><small>${CLIENT_URL} — the OAuth <b>client</b>. Wants to read your notes from the Notes API.</small></header>
      ${t ? loggedIn : loggedOut}
      <div class="card">
        <h3>Experiments</h3>
        <ul>
          <li><a href="/callback?code=attacker-code&state=forged">Simulate a forged callback</a> (lesson 04 — CSRF)</li>
          ${DEBUG_PAGE_ENABLED ? `<li><a href="${AS_URL}/debug" target="_blank">Authorization server&apos;s memory</a> (/debug)</li>` : ""}
        </ul>
      </div>
      <div class="card">
        <h3>Flow log</h3>
        <form method="post" action="/clear-log"><button class="secondary">Clear log</button></form>
        ${logItems ? `<ol class="log">${logItems}</ol>` : '<p><i>Nothing yet. Click "Log in with OAuth Lab".</i></p>'}
      </div>`,
  }));
}
