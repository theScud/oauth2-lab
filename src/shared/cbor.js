// Minimal CBOR decoder (RFC 8949) — just enough for WebAuthn.
//
// WebAuthn packs two things in CBOR: the attestationObject returned at
// registration, and the credential's public key (a COSE_Key, RFC 9052).
// Both only use: unsigned/negative ints, byte strings, text strings, arrays,
// maps and true/false/null. No floats, tags or indefinite lengths needed.

export class CborError extends Error {}

/**
 * Decodes ONE CBOR item from the start of `buf`.
 * Returns { value, length } where length is how many bytes it used —
 * the COSE key sits in the middle of authenticatorData, so we need to know where it ends.
 */
export function decodeFirst(buf) {
  let pos = 0;

  const need = (n) => {
    if (pos + n > buf.length) throw new CborError('Unexpected end of CBOR data');
  };

  function readArgument(info) {
    if (info < 24) return info;
    const size = { 24: 1, 25: 2, 26: 4, 27: 8 }[info];
    if (!size) throw new CborError(`Unsupported CBOR length encoding ${info}`);
    need(size);
    const n = size === 8 ? Number(buf.readBigUInt64BE(pos)) : buf.readUIntBE(pos, size);
    pos += size;
    return n;
  }

  function item() {
    need(1);
    const initial = buf[pos++];
    const major = initial >> 5;
    const info = initial & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new CborError(`Unsupported CBOR simple value ${info}`);
    }
    const arg = readArgument(info);
    switch (major) {
      case 0: return arg; // unsigned int
      case 1: return -1 - arg; // negative int: COSE uses these as map keys (-1 = crv, -2 = x, -3 = y)
      case 2: { need(arg); const b = buf.subarray(pos, pos + arg); pos += arg; return Buffer.from(b); }
      case 3: { need(arg); const s = buf.toString('utf8', pos, pos + arg); pos += arg; return s; }
      case 4: return Array.from({ length: arg }, item);
      case 5: {
        const map = new Map(); // a Map, because COSE keys are integers
        for (let i = 0; i < arg; i++) map.set(item(), item());
        return map;
      }
      default: throw new CborError(`Unsupported CBOR major type ${major}`);
    }
  }

  const value = item();
  return { value, length: pos };
}

export function decode(buf) {
  const { value, length } = decodeFirst(buf);
  if (length !== buf.length) throw new CborError('Trailing bytes after CBOR item');
  return value;
}
