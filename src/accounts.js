// ============================================================================
//  ACCOUNTS — the user store of the Authorization Server, plus the pieces
//  passwordless login needs: one-time codes and a (fake) message outbox.
//
//  Used by src/auth-server.js. Nothing here speaks HTTP.
// ============================================================================
import { scryptSync, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { logger, randomToken } from './shared/http.js';
import { query } from './shared/db.js';

const log = logger('AS');

// ---------------------------------------------------------------------------
// Passwords are stored as scrypt hashes: slow on purpose, salted per user, so a
// leaked database doesn't hand out passwords. Never store or log the password.
// ---------------------------------------------------------------------------
export function hashPassword(password) {
  const salt = randomBytes(16);
  return `scrypt$${salt.toString('base64url')}$${scryptSync(password, salt, 32).toString('base64url')}`;
}

export function checkPassword(stored, password) {
  if (!stored || typeof password !== 'string') return false;
  const [, salt, key] = stored.split('$');
  const candidate = scryptSync(password, Buffer.from(salt, 'base64url'), 32);
  return timingSafeEqual(candidate, Buffer.from(key, 'base64url'));
}

// ---------------------------------------------------------------------------
// Users. id is the stable "sub" the rest of the system sees; email and phone
// can change, so they're never used as ids.
// ---------------------------------------------------------------------------
// Stored in Postgres (table "users"): the whole user object as JSON, with email and
// phone copied into their own columns so they can be looked up and kept unique.
const USER_DEFAULTS = { email: null, emailVerified: false, phone: null, phoneVerified: false, totp: null };

export async function saveUser(user) {
  const full = { ...USER_DEFAULTS, ...user };
  await query(
    `INSERT INTO users (id, email, phone, data) VALUES ($1, $2, $3, $4)
     ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email, phone = EXCLUDED.phone, data = EXCLUDED.data`,
    [full.id, full.email, full.phone, full],
  );
  return full;
}

export async function getUser(id) {
  const { rows } = await query('SELECT data FROM users WHERE id = $1', [id]);
  return rows[0]?.data ?? null;
}

// Passkeys (table "passkeys"): only the public key and sign counter are kept, never a secret.
export async function savePasskey(credentialId, passkey) {
  await query(
    `INSERT INTO passkeys (credential_id, user_id, data) VALUES ($1, $2, $3)
     ON CONFLICT (credential_id) DO UPDATE SET data = EXCLUDED.data`,
    [credentialId, passkey.userId, passkey],
  );
}

export async function getPasskey(credentialId) {
  const { rows } = await query('SELECT data FROM passkeys WHERE credential_id = $1', [credentialId]);
  return rows[0]?.data ?? null;
}

export async function listPasskeys() {
  const { rows } = await query('SELECT credential_id, data FROM passkeys ORDER BY data->>\'createdAt\'');
  return rows.map((r) => ({ credentialId: r.credential_id, ...r.data }));
}

// The two demo accounts from the lab's README. Inserted only if missing, so changes made
// while the server runs (a new password, a new phone) survive a restart.
export async function seedDemoAccounts() {
  const demo = [
    {
      id: 'alice',
      name: 'Alice Liddell',
      password: hashPassword('wonderland'),
      email: 'alice@example.com',
      emailVerified: true,
      phone: '+15550100001',
      phoneVerified: true,
    },
    { id: 'bob', name: 'Bob the Builder', password: hashPassword('builder'), email: 'bob@example.com', emailVerified: true },
  ];
  for (const user of demo) {
    const full = { ...USER_DEFAULTS, ...user };
    await query(
      `INSERT INTO users (id, email, phone, data) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING`,
      [full.id, full.email, full.phone, full],
    );
  }
}
await seedDemoAccounts();

/** 'email', 'phone' (E.164, e.g. +4915112345678), 'username', or null if it's none of them. */
export function identifierType(value) {
  const v = normalizeIdentifier(value);
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return 'email';
  if (/^\+[1-9]\d{6,14}$/.test(v)) return 'phone';
  if (/^[a-z][a-z0-9_-]{1,31}$/.test(v)) return 'username';
  return null;
}

export const normalizeIdentifier = (value = '') => {
  const v = String(value).trim().toLowerCase();
  return v.startsWith('+') || /^[\d\s()-]+$/.test(v) ? v.replace(/[\s()-]/g, '') : v;
};

/** The user whose id, email or phone is `identifier`, or null. */
export async function findUser(identifier) {
  const v = normalizeIdentifier(identifier);
  const { rows } = await query('SELECT data FROM users WHERE id = $1 OR email = $1 OR phone = $1 LIMIT 1', [v]);
  return rows[0]?.data ?? null;
}

export async function createUser({ name, email = null, phone = null, passwordHash = null }) {
  const user = await saveUser({
    id: `u_${randomToken(6)}`,
    name,
    password: passwordHash,
    email,
    emailVerified: Boolean(email),
    phone,
    phoneVerified: Boolean(phone),
  });
  log(`account ${user.id} created (${email ?? phone})`);
  return user;
}

/** "a***e@example.com", "+49•••••5678": enough for the user to recognise, not enough to harvest. */
export function mask(value) {
  if (!value) return '';
  if (value.includes('@')) {
    const [local, domain] = value.split('@');
    return `${local[0]}***${local.length > 1 ? local.at(-1) : ''}@${domain}`;
  }
  return `${value.slice(0, 3)}${'•'.repeat(Math.max(value.length - 7, 2))}${value.slice(-4)}`;
}

/** Public view of an account, for GET /account. */
export const accountView = (user) => ({
  sub: user.id,
  name: user.name,
  email: user.email,
  email_verified: user.emailVerified,
  phone: user.phone,
  phone_verified: user.phoneVerified,
  has_password: Boolean(user.password),
  totp_enabled: Boolean(user.totp?.enabled),
});

// ---------------------------------------------------------------------------
// One-time codes. 6 digits from a CSPRNG, valid 5 minutes, 5 attempts.
// The attempt limit is what makes 6 digits enough: 5 guesses in a million.
// ---------------------------------------------------------------------------
export const OTP_TTL = 300;
export const MAX_ATTEMPTS = 5;
export const newOtp = () => String(randomInt(0, 1_000_000)).padStart(6, '0');

export function otpMatches(expected, given) {
  if (!expected || typeof given !== 'string' || given.length !== expected.length) return false;
  return timingSafeEqual(Buffer.from(expected), Buffer.from(given));
}

// ---------------------------------------------------------------------------
// The outbox: where a real server would call an email or SMS provider, the lab
// writes the message here (and to the log). Each message is filed under the
// flow that caused it (an auth_session or verification_id), and can only be read
// with that id, which only the app running the flow has.
// ---------------------------------------------------------------------------
const outbox = [];

export function deliver({ ref, channel, to, text }) {
  outbox.push({ ref, channel, to, text, at: new Date().toISOString() });
  if (outbox.length > 500) outbox.shift();
  log(`outbox ${channel} -> ${to ? mask(to) : '(nobody)'}: ${text}`);
}

export const outboxFor = (ref) => outbox.filter((m) => m.ref === ref).map(({ ref: _, ...m }) => m);
