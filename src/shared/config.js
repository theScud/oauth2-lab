// Where each party lives. In real life these would be three different
// organisations on three different domains, all over HTTPS.
//
// Locally: everything on localhost, ports below.
// Hosted (Render etc.): each server runs as its own service. The host sets PORT,
// and AS_URL / RS_URL / CLIENT_URL hold the public https:// addresses.
//
// LAB_PORT_OFFSET shifts every local port (npm test uses 10000) so the test
// suite can run while your demo is up on the normal ports.
const OFFSET = Number(process.env.LAB_PORT_OFFSET ?? 0);
const HOST_PORT = process.env.PORT ? Number(process.env.PORT) : null; // one server per process when set

export const PORTS = {
  AS: HOST_PORT ?? 9000 + OFFSET,
  RS: HOST_PORT ?? 9001 + OFFSET,
  CLIENT: HOST_PORT ?? 8080 + OFFSET,
};

const trim = (url) => url.replace(/\/+$/, '');

export const AS_URL = trim(process.env.AS_URL ?? `http://localhost:${PORTS.AS}`); // Authorization Server
export const RS_URL = trim(process.env.RS_URL ?? `http://localhost:${PORTS.RS}`); // Resource Server (the API)
export const CLIENT_URL = trim(process.env.CLIENT_URL ?? `http://localhost:${PORTS.CLIENT}`); // Client (the web app)

// /debug dumps every live token. Handy on your laptop, unacceptable on the internet.
export const DEBUG_PAGE_ENABLED = process.env.LAB_DEBUG !== 'false';

// Passkeys from a native iOS app: the app may only use the AS's domain as its
// passkey RP ID if the AS lists it in /.well-known/apple-app-site-association.
// Format: "<TEAM ID>.<bundle id>", comma-separated, e.g. "ABCDE12345.com.oauthlab.demo".
export const APPLE_APP_IDS = (process.env.APPLE_APP_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);

// Passkeys from the Android app. Format: "<package>=<SHA-256 signing cert fingerprint>",
// comma-separated, e.g. "com.oauthlab.demo=AB:CD:…". Served as /.well-known/assetlinks.json,
// and turned into the origin Android writes into clientDataJSON (lesson 10).
export const ANDROID_APPS = (process.env.ANDROID_APPS ?? '').split(',').map((s) => s.trim()).filter(Boolean)
  .map((entry) => {
    const [packageName, fingerprint] = entry.split('=');
    const hash = Buffer.from(fingerprint.replaceAll(':', ''), 'hex');
    return {
      packageName,
      fingerprint: fingerprint.toUpperCase(),
      // Android doesn't use https://<domain> as the origin: it names the APP, by
      // the hash of the certificate it was signed with.
      origin: `android:apk-key-hash:${hash.toString('base64url')}`,
    };
  });

// Single sign-on across services (lesson 11). One login at the AS; each service
// is a separate API "audience" with its own profile and notes. A token for one
// service is refused by the others: it carries aud = that service's resource URI
// (RFC 8707 resource indicators).
export const SERVICES = [
  { id: 'berlin', name: 'Notes Berlin' },
  { id: 'singapore', name: 'Notes Singapore' },
  { id: 'tokyo', name: 'Notes Tokyo' },
].map((s) => ({ ...s, resource: `${RS_URL}/services/${s.id}` }));

// The AS's own account API (contacts, authenticator setup) is a resource too.
export const ACCOUNT_RESOURCE = `${AS_URL}/account`;

// The dev outbox (GET /dev/outbox): stands in for real email and SMS delivery.
export const OUTBOX_ENABLED = process.env.LAB_OUTBOX !== 'false';
