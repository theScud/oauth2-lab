// TOTP (RFC 6238): the 6-digit codes of Google Authenticator, 1Password, Authy…
//
// At setup the server and the authenticator app share a random secret (usually
// through a QR code holding an otpauth:// URI). Afterwards both compute
//
//   code = HOTP(secret, counter = floor(unix time / 30 s))          (RFC 4226)
//
// independently. Nothing travels between them, so the codes work offline.
import { createHmac, randomBytes } from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // base32 (RFC 4648): what authenticator apps expect
const STEP_SECONDS = 30;

export function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  let bits = 0, value = 0;
  const out = [];
  for (const char of text.replace(/[=\s]/g, '').toUpperCase()) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) throw new Error(`invalid base32 character "${char}"`);
    value = ((value << 5) | index) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 160 random bits, the size RFC 4226 recommends for HMAC-SHA1. */
export const newTotpSecret = () => base32Encode(randomBytes(20));

/** HOTP (RFC 4226 §5): HMAC-SHA1 of the counter, "dynamically truncated" to 6 digits. */
function hotp(secret, counter) {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac('sha1', secret).update(message).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const number = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(number).padStart(6, '0');
}

export const totpStep = (time = Date.now()) => Math.floor(time / 1000 / STEP_SECONDS);

export const totp = (secret, time = Date.now()) => hotp(base32Decode(secret), totpStep(time));

/**
 * Checks a code, allowing one step of clock drift either way. Returns the
 * matching time step, or null. Codes from a step at or before `lastStep` are
 * refused: a code someone watched you type can't be reused (RFC 6238 §5.2).
 */
export function verifyTotp(secret, code, { lastStep = 0, time = Date.now() } = {}) {
  if (!/^\d{6}$/.test(code ?? '')) return null;
  const key = base32Decode(secret);
  const current = totpStep(time);
  for (const step of [current - 1, current, current + 1]) {
    if (step > lastStep && hotp(key, step) === code) return step;
  }
  return null;
}

/** What the QR code contains. Format: https://github.com/google/google-authenticator/wiki/Key-Uri-Format */
export function otpauthUri({ secret, account, issuer }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=${STEP_SECONDS}`;
}
