// ============================================================================
//  ACCOUNTS — the user store of the Authorization Server, plus the pieces
//  passwordless login needs: one-time codes and a (fake) message outbox.
//
//  Used by src/auth-server.js. Nothing here speaks HTTP.
// ============================================================================
import { scryptSync, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { logger, randomToken } from './shared/http.js';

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
export const users = new Map();

function addUser(user) {
  users.set(user.id, { email: null, emailVerified: false, phone: null, phoneVerified: false, totp: null, ...user });
  return users.get(user.id);
}

addUser({
  id: 'alice',
  name: 'Alice Liddell',
  password: hashPassword('wonderland'),
  email: 'alice@example.com',
  emailVerified: true,
  phone: '+15550100001',
  phoneVerified: true,
});
addUser({ id: 'bob', name: 'Bob the Builder', password: hashPassword('builder'), email: 'bob@example.com', emailVerified: true });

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

export function findUser(identifier) {
  const v = normalizeIdentifier(identifier);
  for (const user of users.values()) {
    if (user.id === v || user.email === v || user.phone === v) return user;
  }
  return null;
}

export function createUser({ name, email = null, phone = null, passwordHash = null }) {
  const user = addUser({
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
