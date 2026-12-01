import type { HexByte, Matrix4x4, MatrixRow } from "./types";

/** 4x4 state matrix storing byte integers (0..255) ordered as state[row][col]. */
export type ByteMatrix = number[][];

/** Error thrown for invalid user inputs/parameters (mapped to HTTP 400). */
export class CryptoInputError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "CryptoInputError";
    this.code = code;
  }
}

export function formatHexByte(byte: number): HexByte {
  return (byte & 0xff).toString(16).padStart(2, "0");
}

/** Remove whitespace and validate even-length hexadecimal string. */
export function normalizeHex(raw: string, fieldName = "input"): string {
  const cleaned = raw.replace(/\s+/g, "").toLowerCase();
  if (cleaned.length === 0) {
    throw new CryptoInputError(
      "EMPTY_INPUT",
      `Field '${fieldName}' tidak boleh kosong.`,
    );
  }
  if (!/^[0-9a-f]+$/.test(cleaned)) {
    throw new CryptoInputError(
      "INVALID_HEX_INPUT",
      `Field '${fieldName}' harus berupa karakter hex yang valid (0-9, a-f).`,
    );
  }
  if (cleaned.length % 2 !== 0) {
    throw new CryptoInputError(
      "INVALID_HEX_LENGTH",
      `Panjang hex pada '${fieldName}' harus genap (kelipatan 2 karakter per byte).`,
    );
  }
  return cleaned;
}

export function hexToBytes(raw: string, fieldName = "input"): Uint8Array {
  const hex = normalizeHex(raw, fieldName);
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += formatHexByte(bytes[i]);
  }
  return out;
}

export function utf8ToBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function bytesToUtf8Strict(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function base64ToBytes(raw: string): Uint8Array {
  const cleaned = raw.replace(/\s+/g, "");
  if (cleaned.length === 0) {
    throw new CryptoInputError("EMPTY_INPUT", "Input Base64 tidak boleh kosong.");
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
    throw new CryptoInputError(
      "INVALID_BASE64_INPUT",
      "Format input Base64 tidak valid.",
    );
  }
  let binary: string;
  try {
    binary = atob(cleaned);
  } catch {
    throw new CryptoInputError("INVALID_BASE64_INPUT", "Format input Base64 tidak valid.");
  }
  if (btoa(binary) !== cleaned) {
    throw new CryptoInputError("INVALID_BASE64_INPUT", "Format input Base64 tidak valid.");
  }
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export function bytesToBase64(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 8192)));
  }
  return btoa(chunks.join(""));
}

/** Map a 16-byte block into a 4x4 state matrix using AES column-major order. */
export function bytesToByteMatrix(block: Uint8Array): ByteMatrix {
  if (block.length !== 16) {
    throw new CryptoInputError(
      "INVALID_BLOCK_LENGTH",
      "Setiap blok AES-128 harus tepat 16 byte.",
    );
  }
  const matrix: ByteMatrix = [
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
  ];
  for (let col = 0; col < 4; col++) {
    for (let row = 0; row < 4; row++) {
      matrix[row][col] = block[col * 4 + row];
    }
  }
  return matrix;
}

/** Flatten a 4x4 state matrix back into 16 bytes using AES column-major order. */
export function byteMatrixToBytes(state: ByteMatrix): Uint8Array {
  const out = new Uint8Array(16);
  for (let col = 0; col < 4; col++) {
    for (let row = 0; row < 4; row++) {
      out[col * 4 + row] = state[row][col] & 0xff;
    }
  }
  return out;
}

export function cloneByteMatrix(state: ByteMatrix): ByteMatrix {
  return state.map((row) => [...row]);
}

export function byteMatrixToHexMatrix(state: ByteMatrix): Matrix4x4 {
  const rows = state.map(
    (row) =>
      [
        formatHexByte(row[0]),
        formatHexByte(row[1]),
        formatHexByte(row[2]),
        formatHexByte(row[3]),
      ] as MatrixRow,
  );
  return [rows[0], rows[1], rows[2], rows[3]];
}

export function xorBlocks(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

/** Apply PKCS#7 padding to a 16-byte block boundary (always appends 1..16 bytes). */
export function applyPkcs7(data: Uint8Array): Uint8Array {
  const padLen = 16 - (data.length % 16);
  const out = new Uint8Array(data.length + padLen);
  out.set(data, 0);
  out.fill(padLen, data.length);
  return out;
}

/** Validate and strip PKCS#7 padding from decrypted blocks. */
export function removePkcs7(data: Uint8Array): Uint8Array {
  if (data.length === 0 || data.length % 16 !== 0) {
    throw new CryptoInputError(
      "INVALID_PADDING",
      "Panjang data hasil dekripsi bukan kelipatan 16 byte.",
    );
  }
  const padLen = data[data.length - 1];
  if (padLen < 1 || padLen > 16) {
    throw new CryptoInputError(
      "INVALID_PADDING",
      "Byte padding PKCS#7 tidak valid (mungkin key atau IV salah).",
    );
  }
  for (let i = data.length - padLen; i < data.length; i++) {
    if (data[i] !== padLen) {
      throw new CryptoInputError(
        "INVALID_PADDING",
        "Struktur padding PKCS#7 rusak (mungkin key atau IV salah).",
      );
    }
  }
  return data.slice(0, data.length - padLen);
}
