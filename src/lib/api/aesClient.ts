import { buildRconTable, RCON } from "@/lib/crypto/gf256";
import type {
  AesDecryptRequest,
  AesEncryptRequest,
  AesErrorResponse,
  AesTraceResponse,
  KeyExpansionSampleSteps,
  KeyExpansionTrace,
  Matrix4x4,
  MatrixRow,
  Round,
  RoundKeyDerivation,
  RoundKeyEntry,
  RoundKeyWordXor,
  Step,
} from "@/lib/crypto/types";

export interface AesClientResult {
  data: AesTraceResponse;
  source: "api" | "fallback";
}

export class AesClientError extends Error {
  code: string;
  status: number;

  constructor(code: string, message: string, status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

/** Standard NIST FIPS-197 Appendix B Test Vector */
export const NIST_VECTOR = {
  plaintextHex: "00112233445566778899aabbccddeeff",
  keyHex: "000102030405060708090a0b0c0d0e0f",
  ciphertextHex: "69c4e0d86a7b0430d8cdb78070b4c55a",
} as const;

/**
 * Calls POST /api/aes128/encrypt.
 * Falls back to local NIST FIPS-197 simulation if the backend route is not yet available (404/network error).
 */
export async function encryptAes128(
  payload: AesEncryptRequest,
  signal?: AbortSignal
): Promise<AesClientResult> {
  try {
    const res = await fetch("/api/aes128/encrypt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal,
    });

    if (res.ok) {
      const data = (await res.json()) as AesTraceResponse;
      return { data, source: "api" };
    }

    if (res.status === 404 || res.status === 405) {
      return {
        data: simulateLocalEncrypt(payload),
        source: "fallback",
      };
    }

    const errBody = (await res.json().catch(() => null)) as AesErrorResponse | null;
    throw new AesClientError(
      errBody?.code ?? "API_ERROR",
      errBody?.message ?? `Permintaan gagal dengan status ${res.status}.`,
      res.status
    );
  } catch (err) {
    if (err instanceof AesClientError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    return {
      data: simulateLocalEncrypt(payload),
      source: "fallback",
    };
  }
}

/**
 * Calls POST /api/aes128/decrypt.
 * Falls back to local NIST FIPS-197 simulation if the backend route is not yet available (404/network error).
 */
export async function decryptAes128(
  payload: AesDecryptRequest,
  signal?: AbortSignal
): Promise<AesClientResult> {
  try {
    const res = await fetch("/api/aes128/decrypt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal,
    });

    if (res.ok) {
      const data = (await res.json()) as AesTraceResponse;
      return { data, source: "api" };
    }

    if (res.status === 404 || res.status === 405) {
      return {
        data: simulateLocalDecrypt(payload),
        source: "fallback",
      };
    }

    const errBody = (await res.json().catch(() => null)) as AesErrorResponse | null;
    throw new AesClientError(
      errBody?.code ?? "API_ERROR",
      errBody?.message ?? `Permintaan gagal dengan status ${res.status}.`,
      res.status
    );
  } catch (err) {
    if (err instanceof AesClientError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    return {
      data: simulateLocalDecrypt(payload),
      source: "fallback",
    };
  }
}

// ============================================================================
// Local NIST FIPS-197 AES-128 Fallback Engine (Used only when backend is 404)
// ============================================================================

// prettier-ignore
const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);

const INV_SBOX = (() => {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) inv[SBOX[i]] = i;
  return inv;
})();


function hexByte(b: number): string {
  return (b & 0xff).toString(16).padStart(2, "0");
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, hexByte).join("");
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new AesClientError("INVALID_HEX_INPUT", "Input hex hanya boleh berisi karakter 0-9 dan a-f dengan panjang genap.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  try {
    const binary = atob(b64.trim());
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    throw new AesClientError("INVALID_BASE64_INPUT", "Format Base64 ciphertext tidak valid.");
  }
}

function stateToMatrix(state: Uint8Array): Matrix4x4 {
  const rows: MatrixRow[] = [];
  for (let r = 0; r < 4; r++) {
    rows.push([
      hexByte(state[r]),
      hexByte(state[4 + r]),
      hexByte(state[8 + r]),
      hexByte(state[12 + r]),
    ]);
  }
  return rows as Matrix4x4;
}

function xtime(a: number): number {
  return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
}

function gmul(a: number, b: number): number {
  let p = 0;
  let aa = a;
  let bb = b;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    const hi = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hi) aa ^= 0x1b;
    bb >>= 1;
  }
  return p;
}

function expandKey(keyBytes: Uint8Array): { roundKeysBytes: Uint8Array[]; trace: KeyExpansionTrace } {
  const w = new Uint8Array(176);
  w.set(keyBytes, 0);

  let prevWordHex = "";
  let rotWordHex = "";
  let subWordHex = "";
  let rconHex = "";
  let xorRconHex = "";
  let baseWordHex = "";
  let resultWordHex = "";

  const firstWordStepsByRound = new Map<number, KeyExpansionSampleSteps>();
  const otherWordsByRound = new Map<number, RoundKeyWordXor[]>();

  for (let i = 4; i < 44; i++) {
    const prev = w.slice((i - 1) * 4, i * 4);
    const base = w.slice((i - 4) * 4, (i - 3) * 4);
    const temp = new Uint8Array(prev);
    const roundIdx = Math.floor(i / 4);

    if (i % 4 === 0) {
      const rot = new Uint8Array([temp[1], temp[2], temp[3], temp[0]]);
      const sub = new Uint8Array([SBOX[rot[0]], SBOX[rot[1]], SBOX[rot[2]], SBOX[rot[3]]]);
      const rconVal = RCON[roundIdx];
      const xorRcon = new Uint8Array([sub[0] ^ rconVal, sub[1], sub[2], sub[3]]);

      temp.set(xorRcon);

      for (let j = 0; j < 4; j++) {
        w[i * 4 + j] = base[j] ^ temp[j];
      }
      const nextWordHex = bytesToHex(w.slice(i * 4, (i + 1) * 4));
      const steps: KeyExpansionSampleSteps = {
        prevWordHex: bytesToHex(prev),
        rotWordHex: bytesToHex(rot),
        subWordHex: bytesToHex(sub),
        rconHex: `${hexByte(rconVal)}000000`,
        xorRconHex: bytesToHex(xorRcon),
        baseWordHex: bytesToHex(base),
        resultWordHex: nextWordHex,
      };
      firstWordStepsByRound.set(roundIdx, steps);

      if (i === 4) {
        prevWordHex = steps.prevWordHex;
        rotWordHex = steps.rotWordHex;
        subWordHex = steps.subWordHex;
        rconHex = steps.rconHex;
        xorRconHex = steps.xorRconHex;
        baseWordHex = steps.baseWordHex;
        resultWordHex = steps.resultWordHex;
      }
    } else {
      for (let j = 0; j < 4; j++) {
        w[i * 4 + j] = base[j] ^ temp[j];
      }
      const list = otherWordsByRound.get(roundIdx) ?? [];
      list.push({
        wordIndex: i,
        baseWordIndex: i - 4,
        prevWordIndex: i - 1,
        baseWordHex: bytesToHex(base),
        prevWordHex: bytesToHex(prev),
        resultWordHex: bytesToHex(w.slice(i * 4, (i + 1) * 4)),
      });
      otherWordsByRound.set(roundIdx, list);
    }
  }

  const roundKeysBytes: Uint8Array[] = [];
  const roundKeys: RoundKeyEntry[] = [];
  for (let r = 0; r <= 10; r++) {
    const slice = w.slice(r * 16, (r + 1) * 16);
    roundKeysBytes.push(slice);
    const label =
      r === 0
        ? "K0 (Init Enkripsi / Final Dekripsi)"
        : r === 10
          ? "K10 (Final Enkripsi / Init Dekripsi)"
          : `K${r} (Ronde ${r})`;
    const firstWordSteps = firstWordStepsByRound.get(r);
    const derivation: RoundKeyDerivation | undefined = firstWordSteps
      ? {
          firstWordIndex: r * 4,
          firstWordSteps,
          otherWords: otherWordsByRound.get(r) ?? [],
        }
      : undefined;

    roundKeys.push({
      round: r,
      label,
      keyHex: bytesToHex(slice),
      matrix: stateToMatrix(slice),
      ...(derivation ? { derivation } : {}),
    });
  }

  return {
    roundKeysBytes,
    trace: {
      sampleWordIndex: 4,
      sampleSteps: {
        prevWordHex,
        rotWordHex,
        subWordHex,
        rconHex,
        xorRconHex,
        baseWordHex,
        resultWordHex,
      },
      roundKeys,
      rconTable: buildRconTable(),
    },
  };
}

function addRoundKey(state: Uint8Array, rk: Uint8Array): { next: Uint8Array; calcs: string[] } {
  const next = new Uint8Array(16);
  const calcs: string[] = [];
  for (let i = 0; i < 16; i++) {
    next[i] = state[i] ^ rk[i];
    calcs.push(`${hexByte(state[i])}⊕${hexByte(rk[i])}=${hexByte(next[i])}`);
  }
  return { next, calcs };
}

function subBytes(state: Uint8Array): { next: Uint8Array; calcs: string[] } {
  const next = new Uint8Array(16);
  const calcs: string[] = [];
  for (let i = 0; i < 16; i++) {
    next[i] = SBOX[state[i]];
    calcs.push(`SBox[${hexByte(state[i])}]→${hexByte(next[i])}`);
  }
  return { next, calcs };
}

function invSubBytes(state: Uint8Array): { next: Uint8Array; calcs: string[] } {
  const next = new Uint8Array(16);
  const calcs: string[] = [];
  for (let i = 0; i < 16; i++) {
    next[i] = INV_SBOX[state[i]];
    calcs.push(`InvSBox[${hexByte(state[i])}]→${hexByte(next[i])}`);
  }
  return { next, calcs };
}

function shiftRows(state: Uint8Array): { next: Uint8Array; calcs: string[] } {
  const next = new Uint8Array(16);
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      next[c * 4 + r] = state[((c + r) % 4) * 4 + r];
    }
  }
  return {
    next,
    calcs: [
      "Row 0: geser 0 byte",
      "Row 1: geser kiri 1 byte",
      "Row 2: geser kiri 2 byte",
      "Row 3: geser kiri 3 byte",
    ],
  };
}

function invShiftRows(state: Uint8Array): { next: Uint8Array; calcs: string[] } {
  const next = new Uint8Array(16);
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      next[c * 4 + r] = state[((c - r + 4) % 4) * 4 + r];
    }
  }
  return {
    next,
    calcs: [
      "Row 0: geser 0 byte",
      "Row 1: geser kanan 1 byte",
      "Row 2: geser kanan 2 byte",
      "Row 3: geser kanan 3 byte",
    ],
  };
}

function mixColumns(state: Uint8Array): { next: Uint8Array; calcs: string[] } {
  const next = new Uint8Array(16);
  const calcs: string[] = [];
  const coeffs = [
    [0x02, 0x03, 0x01, 0x01],
    [0x01, 0x02, 0x03, 0x01],
    [0x01, 0x01, 0x02, 0x03],
    [0x03, 0x01, 0x01, 0x02],
  ];
  for (let c = 0; c < 4; c++) {
    const col = [state[c * 4], state[c * 4 + 1], state[c * 4 + 2], state[c * 4 + 3]];
    next[c * 4] = xtime(col[0]) ^ xtime(col[1]) ^ col[1] ^ col[2] ^ col[3];
    next[c * 4 + 1] = col[0] ^ xtime(col[1]) ^ xtime(col[2]) ^ col[2] ^ col[3];
    next[c * 4 + 2] = col[0] ^ col[1] ^ xtime(col[2]) ^ xtime(col[3]) ^ col[3];
    next[c * 4 + 3] = xtime(col[0]) ^ col[0] ^ col[1] ^ col[2] ^ xtime(col[3]);
    for (let r = 0; r < 4; r++) {
      const terms = coeffs[r].map((coef, idx) => {
        const val = hexByte(col[idx]);
        return coef === 1 ? val : `(${hexByte(coef)}·${val})`;
      });
      calcs.push(`${terms.join("⊕")}=${hexByte(next[c * 4 + r])}`);
    }
  }
  return { next, calcs };
}

function invMixColumns(state: Uint8Array): { next: Uint8Array; calcs: string[] } {
  const next = new Uint8Array(16);
  const calcs: string[] = [];
  const coeffs = [
    [0x0e, 0x0b, 0x0d, 0x09],
    [0x09, 0x0e, 0x0b, 0x0d],
    [0x0d, 0x09, 0x0e, 0x0b],
    [0x0b, 0x0d, 0x09, 0x0e],
  ];
  for (let c = 0; c < 4; c++) {
    const col = [state[c * 4], state[c * 4 + 1], state[c * 4 + 2], state[c * 4 + 3]];
    next[c * 4] = gmul(col[0], 0x0e) ^ gmul(col[1], 0x0b) ^ gmul(col[2], 0x0d) ^ gmul(col[3], 0x09);
    next[c * 4 + 1] = gmul(col[0], 0x09) ^ gmul(col[1], 0x0e) ^ gmul(col[2], 0x0b) ^ gmul(col[3], 0x0d);
    next[c * 4 + 2] = gmul(col[0], 0x0d) ^ gmul(col[1], 0x09) ^ gmul(col[2], 0x0e) ^ gmul(col[3], 0x0b);
    next[c * 4 + 3] = gmul(col[0], 0x0b) ^ gmul(col[1], 0x0d) ^ gmul(col[2], 0x09) ^ gmul(col[3], 0x0e);
    for (let r = 0; r < 4; r++) {
      const terms = coeffs[r].map((coef, idx) => `(${hexByte(coef)}·${hexByte(col[idx])})`);
      calcs.push(`${terms.join("⊕")}=${hexByte(next[c * 4 + r])}`);
    }
  }
  return { next, calcs };
}

function parseKey16(key: string, keyFormat: "hex" | "utf8"): Uint8Array {
  const bytes =
    keyFormat === "hex" ? hexToBytes(key) : new TextEncoder().encode(key);
  if (bytes.length !== 16) {
    throw new AesClientError(
      "INVALID_KEY_LENGTH",
      "Key AES-128 harus tepat 16 byte (32 karakter hex atau 16 byte UTF-8)."
    );
  }
  return bytes;
}

function encryptBlock(block: Uint8Array, roundKeys: Uint8Array[], recordTrace: boolean) {
  const rounds: Round[] = [];
  let state: Uint8Array = new Uint8Array(block);

  const r0 = addRoundKey(state, roundKeys[0]);
  if (recordTrace) {
    rounds.push({
      index: 0,
      type: "initial",
      label: "Initial Round",
      roundKeyHex: bytesToHex(roundKeys[0]),
      roundKeyMatrix: stateToMatrix(roundKeys[0]),
      steps: [
        {
          id: "0.1",
          operation: "AddRoundKey",
          before: stateToMatrix(state),
          roundKey: stateToMatrix(roundKeys[0]),
          after: stateToMatrix(r0.next),
          calculations: r0.calcs,
        },
      ],
    });
  }
  state = r0.next;

  for (let r = 1; r <= 10; r++) {
    const steps: Step[] = [];
    const sb = subBytes(state);
    if (recordTrace) {
      steps.push({
        id: `${r}.1`,
        operation: "SubBytes",
        before: stateToMatrix(state),
        after: stateToMatrix(sb.next),
        calculations: sb.calcs,
      });
    }
    state = sb.next;

    const sr = shiftRows(state);
    if (recordTrace) {
      steps.push({
        id: `${r}.2`,
        operation: "ShiftRows",
        before: stateToMatrix(state),
        after: stateToMatrix(sr.next),
        calculations: sr.calcs,
      });
    }
    state = sr.next;

    if (r < 10) {
      const mc = mixColumns(state);
      if (recordTrace) {
        steps.push({
          id: `${r}.3`,
          operation: "MixColumns",
          before: stateToMatrix(state),
          after: stateToMatrix(mc.next),
          calculations: mc.calcs,
        });
      }
      state = mc.next;
    }

    const ark = addRoundKey(state, roundKeys[r]);
    if (recordTrace) {
      steps.push({
        id: `${r}.${r < 10 ? 4 : 3}`,
        operation: "AddRoundKey",
        before: stateToMatrix(state),
        roundKey: stateToMatrix(roundKeys[r]),
        after: stateToMatrix(ark.next),
        calculations: ark.calcs,
      });
      rounds.push({
        index: r,
        type: r < 10 ? "main" : "final",
        label: r < 10 ? `Ronde ${r}` : "Ronde 10 (Final)",
        roundKeyHex: bytesToHex(roundKeys[r]),
        roundKeyMatrix: stateToMatrix(roundKeys[r]),
        steps,
      });
    }
    state = ark.next;
  }

  return { output: state, rounds };
}

function decryptBlock(block: Uint8Array, roundKeys: Uint8Array[], recordTrace: boolean) {
  const rounds: Round[] = [];
  let state: Uint8Array = new Uint8Array(block);

  const r0 = addRoundKey(state, roundKeys[10]);
  if (recordTrace) {
    rounds.push({
      index: 0,
      type: "initial",
      label: "Initial Round (⊕ K10)",
      roundKeyHex: bytesToHex(roundKeys[10]),
      roundKeyMatrix: stateToMatrix(roundKeys[10]),
      steps: [
        {
          id: "0.1",
          operation: "AddRoundKey",
          before: stateToMatrix(state),
          roundKey: stateToMatrix(roundKeys[10]),
          after: stateToMatrix(r0.next),
          calculations: r0.calcs,
        },
      ],
    });
  }
  state = r0.next;

  for (let r = 1; r <= 10; r++) {
    const rk = roundKeys[10 - r];
    const steps: Step[] = [];

    const isr = invShiftRows(state);
    if (recordTrace) {
      steps.push({
        id: `${r}.1`,
        operation: "InvShiftRows",
        before: stateToMatrix(state),
        after: stateToMatrix(isr.next),
        calculations: isr.calcs,
      });
    }
    state = isr.next;

    const isb = invSubBytes(state);
    if (recordTrace) {
      steps.push({
        id: `${r}.2`,
        operation: "InvSubBytes",
        before: stateToMatrix(state),
        after: stateToMatrix(isb.next),
        calculations: isb.calcs,
      });
    }
    state = isb.next;

    const ark = addRoundKey(state, rk);
    if (recordTrace) {
      steps.push({
        id: `${r}.3`,
        operation: "AddRoundKey",
        before: stateToMatrix(state),
        roundKey: stateToMatrix(rk),
        after: stateToMatrix(ark.next),
        calculations: ark.calcs,
      });
    }
    state = ark.next;

    if (r < 10) {
      const imc = invMixColumns(state);
      if (recordTrace) {
        steps.push({
          id: `${r}.4`,
          operation: "InvMixColumns",
          before: stateToMatrix(state),
          after: stateToMatrix(imc.next),
          calculations: imc.calcs,
        });
      }
      state = imc.next;
    }

    if (recordTrace) {
      rounds.push({
        index: r,
        type: r < 10 ? "main" : "final",
        label: r < 10 ? `Ronde ${r}` : "Ronde 10 (Final)",
        roundKeyHex: bytesToHex(rk),
        roundKeyMatrix: stateToMatrix(rk),
        steps,
      });
    }
  }

  return { output: state, rounds };
}

function xorBlock16(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = a[i] ^ b[i];
  return out;
}

function parseIv16(iv: string | undefined, required: boolean): Uint8Array | undefined {
  if (!iv || !iv.trim()) {
    if (required) {
      throw new AesClientError(
        "MISSING_IV",
        "Mode CBC membutuhkan parameter 'iv' (16 byte / 32 karakter hex)."
      );
    }
    return undefined;
  }
  const bytes = hexToBytes(iv);
  if (bytes.length !== 16) {
    throw new AesClientError(
      "INVALID_IV_LENGTH",
      "IV harus tepat 16 byte (32 karakter hex)."
    );
  }
  return bytes;
}

function simulateLocalEncrypt(req: AesEncryptRequest): AesTraceResponse {
  const cipherMode = req.cipherMode ?? "ECB";
  const padding = req.padding ?? (req.inputFormat === "hex" ? "none" : "pkcs7");
  const keyBytes = parseKey16(req.key, req.keyFormat);
  const rawInput =
    req.inputFormat === "hex" ? hexToBytes(req.input) : new TextEncoder().encode(req.input);

  let padded: Uint8Array;
  if (padding === "pkcs7") {
    const padLen = 16 - (rawInput.length % 16);
    padded = new Uint8Array(rawInput.length + padLen);
    padded.set(rawInput);
    padded.fill(padLen, rawInput.length);
  } else {
    if (rawInput.length === 0 || rawInput.length % 16 !== 0) {
      throw new AesClientError(
        "INVALID_INPUT_LENGTH",
        "Plaintext dengan padding 'none' harus kelipatan 16 byte (32 karakter hex)."
      );
    }
    padded = rawInput;
  }

  let ivBytes: Uint8Array | undefined;
  if (cipherMode === "CBC") {
    ivBytes = parseIv16(req.iv, false);
    if (!ivBytes) {
      ivBytes = new Uint8Array(16);
      crypto.getRandomValues(ivBytes);
    }
  }

  const { roundKeysBytes, trace } = expandKey(keyBytes);
  const blockCount = padded.length / 16;
  const output = new Uint8Array(padded.length);
  let firstRounds: Round[] = [];
  let prevBlock = ivBytes;

  for (let b = 0; b < blockCount; b++) {
    const plainBlock = padded.slice(b * 16, (b + 1) * 16);
    const blockIn =
      cipherMode === "CBC" && prevBlock ? xorBlock16(plainBlock, prevBlock) : plainBlock;
    const { output: outBlock, rounds } = encryptBlock(
      blockIn,
      roundKeysBytes,
      b === 0
    );
    output.set(outBlock, b * 16);
    if (b === 0) firstRounds = rounds;
    prevBlock = outBlock;
  }

  return {
    mode: "encrypt",
    algorithm: "AES-128",
    status: "success",
    meta: {
      nb: 4,
      nk: 4,
      nr: 10,
      cipherMode,
      padding,
      blockCount,
      ...(ivBytes ? { ivHex: bytesToHex(ivBytes) } : {}),
    },
    result: {
      outputHex: bytesToHex(output),
      outputBase64: bytesToBase64(output),
      firstBlockHex: bytesToHex(output.slice(0, 16)),
    },
    keyExpansion: trace,
    rounds: firstRounds,
  };
}

function simulateLocalDecrypt(req: AesDecryptRequest): AesTraceResponse {
  const cipherMode = req.cipherMode ?? "ECB";
  const padding = req.padding ?? "none";
  const keyBytes = parseKey16(req.key, req.keyFormat);
  const rawInput =
    req.inputFormat === "hex" ? hexToBytes(req.input) : base64ToBytes(req.input);

  if (rawInput.length === 0 || rawInput.length % 16 !== 0) {
    throw new AesClientError(
      "INVALID_CIPHERTEXT_LENGTH",
      "Ciphertext harus kelipatan 16 byte (32 karakter hex)."
    );
  }

  const ivBytes = cipherMode === "CBC" ? parseIv16(req.iv, true) : undefined;

  const { roundKeysBytes, trace } = expandKey(keyBytes);
  const blockCount = rawInput.length / 16;
  const output = new Uint8Array(rawInput.length);
  let firstRounds: Round[] = [];
  let prevCipher = ivBytes;

  for (let b = 0; b < blockCount; b++) {
    const cipherBlock = rawInput.slice(b * 16, (b + 1) * 16);
    const { output: outBlock, rounds } = decryptBlock(
      cipherBlock,
      roundKeysBytes,
      b === 0
    );
    const plainBlock =
      cipherMode === "CBC" && prevCipher ? xorBlock16(outBlock, prevCipher) : outBlock;
    output.set(plainBlock, b * 16);
    if (b === 0) firstRounds = rounds;
    prevCipher = cipherBlock;
  }

  let unpadded = output;
  if (padding === "pkcs7") {
    const padLen = output[output.length - 1];
    if (padLen < 1 || padLen > 16) {
      throw new AesClientError("INVALID_PADDING", "PKCS#7 padding tidak valid.");
    }
    for (let i = output.length - padLen; i < output.length; i++) {
      if (output[i] !== padLen) {
        throw new AesClientError("INVALID_PADDING", "PKCS#7 padding tidak valid.");
      }
    }
    unpadded = output.slice(0, output.length - padLen);
  }

  let outputUtf8: string | null = null;
  try {
    outputUtf8 = new TextDecoder("utf-8", { fatal: true }).decode(unpadded);
  } catch {
    outputUtf8 = null;
  }

  return {
    mode: "decrypt",
    algorithm: "AES-128",
    status: "success",
    meta: {
      nb: 4,
      nk: 4,
      nr: 10,
      cipherMode,
      padding,
      blockCount,
      ...(ivBytes ? { ivHex: bytesToHex(ivBytes) } : {}),
    },
    result: {
      outputHex: bytesToHex(unpadded),
      outputUtf8,
      outputBase64: bytesToBase64(unpadded),
      firstBlockHex: bytesToHex(output.slice(0, 16)),
    },
    keyExpansion: trace,
    rounds: firstRounds,
  };
}
