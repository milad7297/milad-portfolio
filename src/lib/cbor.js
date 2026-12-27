// Minimal strict CBOR decoder for WebAuthn attestation objects / COSE keys.
// Intentionally small and reject-oriented: no indefinite lengths, tags, or floats.

export class CborError extends Error {}

function readArgument(bytes, pos, info) {
  if (info < 24) return [info, pos];
  if (info === 24) {
    if (pos + 1 > bytes.length) throw new CborError("truncated");
    return [bytes[pos], pos + 1];
  }
  if (info === 25) {
    if (pos + 2 > bytes.length) throw new CborError("truncated");
    return [(bytes[pos] << 8) | bytes[pos + 1], pos + 2];
  }
  if (info === 26) {
    if (pos + 4 > bytes.length) throw new CborError("truncated");
    const value = (((bytes[pos] << 24) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0);
    return [value, pos + 4];
  }
  if (info === 27) {
    if (pos + 8 > bytes.length) throw new CborError("truncated");
    let value = 0n;
    for (let i = 0; i < 8; i++) value = (value << 8n) | BigInt(bytes[pos + i]);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new CborError("integer too large");
    return [Number(value), pos + 8];
  }
  throw new CborError("unsupported additional information");
}

function readValue(bytes, pos, depth) {
  if (depth > 10) throw new CborError("nesting too deep");
  if (pos >= bytes.length) throw new CborError("truncated");
  const initial = bytes[pos++];
  const major = initial >> 5;
  const info = initial & 0x1f;

  if (major === 7) {
    if (info === 20) return [false, pos];
    if (info === 21) return [true, pos];
    if (info === 22) return [null, pos];
    if (info === 23) return [undefined, pos];
    throw new CborError("unsupported simple/float value");
  }

  const [arg, afterArg] = readArgument(bytes, pos, info);
  pos = afterArg;

  switch (major) {
    case 0:
      return [arg, pos];
    case 1:
      return [-1 - arg, pos];
    case 2: {
      if (pos + arg > bytes.length) throw new CborError("truncated byte string");
      return [bytes.slice(pos, pos + arg), pos + arg];
    }
    case 3: {
      if (pos + arg > bytes.length) throw new CborError("truncated text string");
      let text;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.slice(pos, pos + arg));
      } catch {
        throw new CborError("invalid utf-8");
      }
      return [text, pos + arg];
    }
    case 4: {
      if (arg > 10000) throw new CborError("array too large");
      const arr = [];
      for (let i = 0; i < arg; i++) {
        const [value, next] = readValue(bytes, pos, depth + 1);
        arr.push(value);
        pos = next;
      }
      return [arr, pos];
    }
    case 5: {
      if (arg > 10000) throw new CborError("map too large");
      const map = new Map();
      for (let i = 0; i < arg; i++) {
        const [key, afterKey] = readValue(bytes, pos, depth + 1);
        pos = afterKey;
        const [value, afterValue] = readValue(bytes, pos, depth + 1);
        pos = afterValue;
        if (map.has(key)) throw new CborError("duplicate map key");
        map.set(key, value);
      }
      return [map, pos];
    }
    default:
      throw new CborError("unsupported major type");
  }
}

export function decodeCbor(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) throw new CborError("empty input");
  const [value, offset] = readValue(bytes, 0, 0);
  return { value, offset };
}

export function decodeCborComplete(bytes) {
  const { value, offset } = decodeCbor(bytes);
  if (offset !== bytes.length) throw new CborError("trailing bytes");
  return value;
}
