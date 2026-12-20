// Starts all three parties in one process for convenience.
// They still talk to each other ONLY over HTTP, exactly as if they were
// separate companies' servers. Run them individually with npm run as|rs|client.
import './auth-server.js';
import './resource-server.js';
import './client.js';

setTimeout(() => {
  console.log(`
  ┌───────────────────────────────────────────────────────────────┐
  │  OAuth 2.0 Lab is running                                     │
  │                                                               │
  │  Client app (start here)  http://localhost:8080               │
  │  Authorization Server     http://localhost:9000               │
  │  Resource Server (API)    http://localhost:9001/api/notes     │
  │                                                               │
  │  Users: alice / wonderland     bob / builder                  │
  └───────────────────────────────────────────────────────────────┘
`);
}, 100);
