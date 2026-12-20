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
