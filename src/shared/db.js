// ============================================================================
//  DATABASE — one Postgres for everything that must survive a restart:
//  accounts, passkeys, notes and profiles. Tokens, codes and sessions stay in
//  memory on purpose: losing them only means signing in again.
//
//  DATABASE_URL must be set. Locally: `mise run db-start` (see mise.toml).
//  On Render: the connection string of the oauth2-lab-db database.
//
//  This module runs the migration at import time, with top-level await, so the
//  servers that import it don't start listening until the tables exist.
// ============================================================================
import pg from 'pg';
import { logger } from './http.js';

const log = logger('DB');

const url = process.env.DATABASE_URL;
if (!url) {
  throw new Error('DATABASE_URL is not set. Run `mise run db-start` for a local database, or set it to your Render database URL.');
}

// Render's internal hostname (dpg-…, no dots) has no TLS. External hostnames
// (…render.com) need TLS. Localhost has none.
const host = new URL(url).hostname;
const needsTls = host.includes('.') && !/^(localhost|127\.0\.0\.1)$/.test(host);
export const pool = new pg.Pool({ connectionString: url, ssl: needsTls ? { rejectUnauthorized: false } : false });

// Tests set LAB_RESET_DB=1 so every run starts from an empty database.
const SCHEMA = `
  CREATE TABLE IF NOT EXISTS users (
    id    text PRIMARY KEY,
    email text UNIQUE,
    phone text UNIQUE,
    data  jsonb NOT NULL
  );
  CREATE TABLE IF NOT EXISTS passkeys (
    credential_id text PRIMARY KEY,
    user_id       text NOT NULL,
    data          jsonb NOT NULL
  );
  CREATE TABLE IF NOT EXISTS profiles (
    service text NOT NULL,
    owner   text NOT NULL,
    data    jsonb NOT NULL,
    PRIMARY KEY (service, owner)
  );
  CREATE TABLE IF NOT EXISTS notes (
    id      bigserial PRIMARY KEY,
    service text NOT NULL,
    owner   text NOT NULL,
    text    text NOT NULL,
    created timestamptz NOT NULL DEFAULT now()
  );
  CREATE INDEX IF NOT EXISTS notes_owner ON notes (service, owner);
`;

async function migrate() {
  if (process.env.LAB_RESET_DB === '1') {
    await pool.query('DROP TABLE IF EXISTS notes, profiles, passkeys, users');
    log('database reset (LAB_RESET_DB=1)');
  }
  await pool.query(SCHEMA);
}

await migrate();
log('database ready');

export const query = (text, params) => pool.query(text, params);
