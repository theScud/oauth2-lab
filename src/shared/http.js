// Tiny helpers shared by all three servers. Nothing OAuth-specific lives here —
// the point is to keep the OAuth logic in the server files easy to read.
import { createServer } from 'node:http';
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';

// ---------- request parsing ----------

export async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

// OAuth endpoints speak application/x-www-form-urlencoded (RFC 6749 §4.1.3).
export async function readForm(req) {
  return Object.fromEntries(new URLSearchParams(await readBody(req)));
}

export async function readJsonOrForm(req) {
  const raw = await readBody(req);
  if ((req.headers['content-type'] ?? '').includes('application/json')) {
    return raw ? JSON.parse(raw) : {};
  }
  return Object.fromEntries(new URLSearchParams(raw));
}

export function parseCookies(req) {
  return Object.fromEntries(
    (req.headers.cookie ?? '')
      .split(';')
      .map((c) => c.trim())
      .filter(Boolean)
      .map((c) => {
        const i = c.indexOf('=');
        return [c.slice(0, i), decodeURIComponent(c.slice(i + 1))];
      }),
  );
}

// "Authorization: Basic base64(client_id:client_secret)" — RFC 6749 §2.3.1.
// Note the spec says id and secret are form-urlencoded *before* base64.
export function parseBasicAuth(header) {
  if (!header?.startsWith('Basic ')) return null;
  const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
  const i = decoded.indexOf(':');
  if (i < 0) return null;
  return {
    id: decodeURIComponent(decoded.slice(0, i)),
    secret: decodeURIComponent(decoded.slice(i + 1)),
  };
}

export function basicAuthHeader(id, secret) {
  return 'Basic ' + Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString('base64');
}

// ---------- responses ----------

export function sendJson(res, status, obj, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(obj, null, 2));
}

export function sendHtml(res, status, markup, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', ...headers });
  res.end(markup);
}

export function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

// ---------- crypto ----------

// 32 random bytes => 43 url-safe characters. Unguessable, which is the whole point.
export const randomToken = (bytes = 32) => randomBytes(bytes).toString('base64url');

// PKCE S256: BASE64URL(SHA256(ascii(code_verifier))) — RFC 7636 §4.2.
export const sha256base64url = (input) => createHash('sha256').update(input).digest('base64url');

// Compare secrets in constant time so response timing doesn't leak how many
// leading characters were correct.
export function safeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

// ---------- misc ----------

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export const short = (token) => (token ? `${token.slice(0, 10)}…` : '(none)');

const COLORS = { AS: 35, RS: 36, CLIENT: 33, BOT: 32 };

export function logger(tag) {
  return (...msg) => {
    if (process.env.LAB_QUIET) return;
    console.log(`\x1b[${COLORS[tag] ?? 37}m[${tag}]\x1b[0m`, ...msg);
  };
}

export function serve(tag, port, handler) {
  const log = logger(tag);
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, `http://localhost:${port}`);
    try {
      await handler(req, res, url);
    } catch (err) {
      log('Unhandled error:', err);
      if (!res.headersSent) sendJson(res, 500, { error: 'server_error', error_description: err.message });
    }
  });
  server.listen(port, () => log(`listening on http://localhost:${port}`));
  return server;
}

export function page({ title, accent, body }) {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<style>
  :root { --accent: ${accent}; }
  body { font-family: system-ui, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; color: #222; line-height: 1.5; }
  header { border-left: 6px solid var(--accent); padding-left: .8rem; margin-bottom: 1.5rem; }
  header h1 { margin: 0; }
  header small { color: #666; }
  a { color: var(--accent); }
  button { background: var(--accent); color: #fff; border: 0; padding: .45rem .9rem; border-radius: 6px; cursor: pointer; font-size: .95rem; margin: .2rem .2rem .2rem 0; }
  button.secondary { background: #888; }
  pre { background: #f5f5f7; padding: .7rem; border-radius: 6px; font-size: .82rem; white-space: pre-wrap; word-break: break-all; margin: .3rem 0; }
  code { background: #f0f0f3; padding: 0 .25rem; border-radius: 3px; }
  .card { border: 1px solid #ddd; border-radius: 8px; padding: 1rem; margin: 1rem 0; }
  .error { color: #b00020; font-weight: bold; }
  input[type=text], input[type=password] { padding: .35rem; font-size: 1rem; }
  ol.log li { margin-bottom: .9rem; }
  table { border-collapse: collapse; width: 100%; font-size: .85rem; }
  td, th { border: 1px solid #ddd; padding: .3rem .5rem; text-align: left; vertical-align: top; }
  form.inline { display: inline; }
</style></head><body>${body}</body></html>`;
}
