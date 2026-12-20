// ============================================================================
//  MACHINE CLIENT  —  "Nightly Report Bot"   (run: npm run bot)
//
//  Client Credentials grant (RFC 6749 §4.4): no user, no browser, no consent.
//  The bot authenticates as ITSELF and gets a token for its OWN access.
//  Requires the AS and RS to be running (npm start in another terminal).
// ============================================================================
import { basicAuthHeader, logger } from './shared/http.js';
import { AS_URL, RS_URL } from './shared/config.js';

const log = logger('BOT');
const pretty = (obj) => JSON.stringify(obj, null, 2);

// 1. Get a token: "I am report-bot, here's my secret, I want notes:read".
const scope = process.argv[2] ?? 'notes:read';
log(`POST ${AS_URL}/token  grant_type=client_credentials scope=${scope}`);
const tokenResponse = await fetch(`${AS_URL}/token`, {
  method: 'POST',
  headers: {
    Authorization: basicAuthHeader('report-bot', 'report-bot-secret'),
    'Content-Type': 'application/x-www-form-urlencoded',
  },
  body: new URLSearchParams({ grant_type: 'client_credentials', scope }),
});
const tokens = await tokenResponse.json();
log(`token endpoint -> ${tokenResponse.status}\n${pretty(tokens)}`);
if (!tokenResponse.ok) process.exit(1);

// 2. Use it. Note there's no refresh_token above: when this token expires the
//    bot just repeats step 1.
for (const path of ['/api/notes', '/api/profile']) {
  const r = await fetch(RS_URL + path, { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  const www = r.headers.get('www-authenticate');
  log(`GET ${path} -> ${r.status}${www ? `\n  WWW-Authenticate: ${www}` : ''}\n${pretty(await r.json())}`);
}
