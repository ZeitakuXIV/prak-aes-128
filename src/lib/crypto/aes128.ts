import { randomBytes } from "node:crypto";
import { gmul, INV_SBOX, SBOX } from "./gf256";
import { expandKey } from "./keyExpansion";
import {
  applyPkcs7,
  base64ToBytes,
  ByteMatrix,
  byteMatrixToBytes,
  byteMatrixToHexMatrix,
  bytesToBase64,
  bytesToByteMatrix,
  bytesToHex,
  bytesToUtf8Strict,
  cloneByteMatrix,
  CryptoInputError,
  formatHexByte,
  hexToBytes,
  removePkcs7,
  utf8ToBytes,
  xorBlocks,
} from "./state";
import type {
  AesDecryptRequest,
  AesEncryptRequest,
  AesTraceResponse,
  CipherMode,
  PaddingScheme,
  Round,
  Step,
  StepOperation,
  TraceScope,
} from "./types";

function applySbox(state: ByteMatrix, table: readonly number[]): ByteMatrix {
  const next = cloneByteMatrix(state);
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      next[r][c] = table[state[r][c]];
    }
  }
  return next;
}

function shiftRows(state: ByteMatrix, inverse: boolean): ByteMatrix {
  const next = cloneByteMatrix(state);
  for (let r = 1; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const srcCol = inverse ? (c - r + 4) % 4 : (c + r) % 4;
      next[r][c] = state[r][srcCol];
    }
  }
  return next;
}

const MIX_COLUMNS_MATRIX: readonly [number, number, number, number][] = [
  [0x02, 0x03, 0x01, 0x01],
  [0x01, 0x02, 0x03, 0x01],
  [0x01, 0x01, 0x02, 0x03],
  [0x03, 0x01, 0x01, 0x02],
];

const INV_MIX_COLUMNS_MATRIX: readonly [number, number, number, number][] = [
  [0x0e, 0x0b, 0x0d, 0x09],
  [0x09, 0x0e, 0x0b, 0x0d],
  [0x0d, 0x09, 0x0e, 0x0b],
  [0x0b, 0x0d, 0x09, 0x0e],
];

function mixColumns(state: ByteMatrix, inverse: boolean): ByteMatrix {
  const coeffs = inverse ? INV_MIX_COLUMNS_MATRIX : MIX_COLUMNS_MATRIX;
  const next = cloneByteMatrix(state);
  for (let c = 0; c < 4; c++) {
    for (let r = 0; r < 4; r++) {
      const [m0, m1, m2, m3] = coeffs[r];
      next[r][c] =
        gmul(m0, state[0][c]) ^
        gmul(m1, state[1][c]) ^
        gmul(m2, state[2][c]) ^
        gmul(m3, state[3][c]);
    }
  }
  return next;
}

function addRoundKey(state: ByteMatrix, roundKey: ByteMatrix): ByteMatrix {
  const next = cloneByteMatrix(state);
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      next[r][c] = state[r][c] ^ roundKey[r][c];
    }
  }
  return next;
}

function buildCalculations(
  op: StepOperation,
  before: ByteMatrix,
  after: ByteMatrix,
  roundKey?: ByteMatrix,
): string[] {
  if (op === "SubBytes" || op === "InvSubBytes") {
    const label = op === "SubBytes" ? "SBox" : "InvSBox";
    const items: string[] = [];
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) {
        items.push(`${label}[${formatHexByte(before[r][c])}]→${formatHexByte(after[r][c])}`);
      }
    }
    return items;
  }

  if (op === "ShiftRows" || op === "InvShiftRows") {
    const dir = op === "ShiftRows" ? "<<" : ">>";
    return [0, 1, 2, 3].map(
      (r) =>
        `Row ${r} (${dir}${r}): ${after[r].map((b) => formatHexByte(b)).join(" ")}`,
    );
  }

  if (op === "MixColumns" || op === "InvMixColumns") {
    const coeffs = op === "MixColumns" ? MIX_COLUMNS_MATRIX : INV_MIX_COLUMNS_MATRIX;
    const items: string[] = [];
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) {
        const terms = coeffs[r].map((coef, rowIdx) => {
          const val = formatHexByte(before[rowIdx][c]);
          return coef === 1 ? val : `(${formatHexByte(coef)}·${val})`;
        });
        items.push(`${terms.join("⊕")}=${formatHexByte(after[r][c])}`);
      }
    }
    return items;
  }

  // AddRoundKey
  const items: string[] = [];
  if (roundKey) {
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) {
        items.push(
          `${formatHexByte(before[r][c])}⊕${formatHexByte(roundKey[r][c])}=${formatHexByte(after[r][c])}`,
        );
      }
    }
  }
  return items;
}

function makeStep(
  roundIndex: number,
  stepOrder: number,
  operation: StepOperation,
  before: ByteMatrix,
  after: ByteMatrix,
  roundKey?: ByteMatrix,
): Step {
  return {
    id: `${roundIndex}.${stepOrder}`,
    operation,
    before: byteMatrixToHexMatrix(before),
    after: byteMatrixToHexMatrix(after),
    ...(roundKey ? { roundKey: byteMatrixToHexMatrix(roundKey) } : {}),
    calculations: buildCalculations(operation, before, after, roundKey),
  };
}

function filterTraceRounds(rounds: Round[], scope: TraceScope): Round[] {
  if (scope === "required") {
    return rounds.filter((r) => r.index === 0 || r.index === 1 || r.index === 10);
  }
  return rounds;
}

function encryptSingleBlock(
  block: Uint8Array,
  roundKeyMatrices: ByteMatrix[],
  roundKeysBytes: Uint8Array[],
  captureTrace: boolean,
): { outBlock: Uint8Array; rounds: Round[] } {
  let state = bytesToByteMatrix(block);
  const rounds: Round[] = [];

  // Round 0: Initial AddRoundKey
  const initAfter = addRoundKey(state, roundKeyMatrices[0]);
  if (captureTrace) {
    rounds.push({
      index: 0,
      type: "initial",
      label: "Initial Round",
      roundKeyHex: bytesToHex(roundKeysBytes[0]),
      roundKeyMatrix: byteMatrixToHexMatrix(roundKeyMatrices[0]),
      steps: [makeStep(0, 1, "AddRoundKey", state, initAfter, roundKeyMatrices[0])],
    });
  }
  state = initAfter;

  // Rounds 1..10
  for (let r = 1; r <= 10; r++) {
    const isFinal = r === 10;
    const steps: Step[] = [];

    const afterSub = applySbox(state, SBOX);
    if (captureTrace) steps.push(makeStep(r, 1, "SubBytes", state, afterSub));

    const afterShift = shiftRows(afterSub, false);
    if (captureTrace) steps.push(makeStep(r, 2, "ShiftRows", afterSub, afterShift));

    let beforeAdd = afterShift;
    if (!isFinal) {
      beforeAdd = mixColumns(afterShift, false);
      if (captureTrace) steps.push(makeStep(r, 3, "MixColumns", afterShift, beforeAdd));
    }

    const afterAdd = addRoundKey(beforeAdd, roundKeyMatrices[r]);
    if (captureTrace) {
      steps.push(
        makeStep(
          r,
          isFinal ? 3 : 4,
          "AddRoundKey",
          beforeAdd,
          afterAdd,
          roundKeyMatrices[r],
        ),
      );
      rounds.push({
        index: r,
        type: isFinal ? "final" : "main",
        label: isFinal ? "Ronde 10 (Final)" : `Ronde ${r}`,
        roundKeyHex: bytesToHex(roundKeysBytes[r]),
        roundKeyMatrix: byteMatrixToHexMatrix(roundKeyMatrices[r]),
        steps,
      });
    }

    state = afterAdd;
  }

  return { outBlock: byteMatrixToBytes(state), rounds };
}

function decryptSingleBlock(
  block: Uint8Array,
  roundKeyMatrices: ByteMatrix[],
  roundKeysBytes: Uint8Array[],
  captureTrace: boolean,
): { outBlock: Uint8Array; rounds: Round[] } {
  let state = bytesToByteMatrix(block);
  const rounds: Round[] = [];

  // Round 0 (Initial Decryption): AddRoundKey with K10
  const initAfter = addRoundKey(state, roundKeyMatrices[10]);
  if (captureTrace) {
    rounds.push({
      index: 0,
      type: "initial",
      label: "Initial Round (K10)",
      roundKeyHex: bytesToHex(roundKeysBytes[10]),
      roundKeyMatrix: byteMatrixToHexMatrix(roundKeyMatrices[10]),
      steps: [makeStep(0, 1, "AddRoundKey", state, initAfter, roundKeyMatrices[10])],
    });
  }
  state = initAfter;

  // Rounds 1..10 (using K9 down to K0)
  for (let r = 1; r <= 10; r++) {
    const keyIdx = 10 - r;
    const isFinal = r === 10;
    const steps: Step[] = [];

    const afterInvShift = shiftRows(state, true);
    if (captureTrace) steps.push(makeStep(r, 1, "InvShiftRows", state, afterInvShift));

    const afterInvSub = applySbox(afterInvShift, INV_SBOX);
    if (captureTrace) steps.push(makeStep(r, 2, "InvSubBytes", afterInvShift, afterInvSub));

    const afterAdd = addRoundKey(afterInvSub, roundKeyMatrices[keyIdx]);
    if (captureTrace) {
      steps.push(
        makeStep(r, 3, "AddRoundKey", afterInvSub, afterAdd, roundKeyMatrices[keyIdx]),
      );
    }

    let nextState = afterAdd;
    if (!isFinal) {
      nextState = mixColumns(afterAdd, true);
      if (captureTrace) steps.push(makeStep(r, 4, "InvMixColumns", afterAdd, nextState));
    }

    if (captureTrace) {
      rounds.push({
        index: r,
        type: isFinal ? "final" : "main",
        label: isFinal ? `Ronde 10 (Final, K0)` : `Ronde ${r} (K${keyIdx})`,
        roundKeyHex: bytesToHex(roundKeysBytes[keyIdx]),
        roundKeyMatrix: byteMatrixToHexMatrix(roundKeyMatrices[keyIdx]),
        steps,
      });
    }

    state = nextState;
  }

  return { outBlock: byteMatrixToBytes(state), rounds };
}

function parseKey(key: string, keyFormat: "hex" | "utf8"): Uint8Array {
  const bytes = keyFormat === "hex" ? hexToBytes(key, "key") : utf8ToBytes(key);
  if (bytes.length !== 16) {
    throw new CryptoInputError(
      "INVALID_KEY_LENGTH",
      "Key AES-128 harus tepat 16 byte (32 karakter hex atau 16 byte UTF-8).",
    );
  }
  return bytes;
}

function resolveCipherOptions(
  cipherMode?: CipherMode,
  padding?: PaddingScheme,
  traceScope?: TraceScope,
) {
  const mode: CipherMode = cipherMode ?? "ECB";
  const pad: PaddingScheme = padding ?? "pkcs7";
  const scope: TraceScope = traceScope ?? "all";
  if (mode !== "ECB" && mode !== "CBC") {
    throw new CryptoInputError(
      "INVALID_CIPHER_MODE",
      "cipherMode hanya mendukung 'ECB' atau 'CBC'.",
    );
  }
  if (pad !== "none" && pad !== "pkcs7") {
    throw new CryptoInputError(
      "INVALID_PADDING_SCHEME",
      "padding hanya mendukung 'none' atau 'pkcs7'.",
    );
  }
  if (scope !== "required" && scope !== "all") {
    throw new CryptoInputError(
      "INVALID_TRACE_SCOPE",
      "traceScope hanya mendukung 'required' atau 'all'.",
    );
  }
  return { cipherMode: mode, padding: pad, traceScope: scope };
}

function parseIv(ivHex: string | undefined, required: boolean): Uint8Array | undefined {
  if (!ivHex) {
    if (required) {
      throw new CryptoInputError(
        "MISSING_IV",
        "Mode CBC membutuhkan parameter 'iv' (16 byte / 32 karakter hex).",
      );
    }
    return undefined;
  }
  const bytes = hexToBytes(ivHex, "iv");
  if (bytes.length !== 16) {
    throw new CryptoInputError(
      "INVALID_IV_LENGTH",
      "IV harus tepat 16 byte (32 karakter hex).",
    );
  }
  return bytes;
}

/** Encrypt input bytes with AES-128 and return ciphertext + first-block step trace. */
export function encryptAes128(req: AesEncryptRequest): AesTraceResponse {
  const { cipherMode, padding, traceScope } = resolveCipherOptions(
    req.cipherMode,
    req.padding,
    req.traceScope,
  );
  const keyBytes = parseKey(req.key, req.keyFormat);
  const rawInput =
    req.inputFormat === "hex" ? hexToBytes(req.input, "input") : utf8ToBytes(req.input);

  const padded =
    padding === "pkcs7"
      ? applyPkcs7(rawInput)
      : (() => {
          if (rawInput.length === 0 || rawInput.length % 16 !== 0) {
            throw new CryptoInputError(
              "INVALID_BLOCK_LENGTH",
              "Dengan padding 'none', panjang input harus kelipatan 16 byte (minimal 16 byte).",
            );
          }
          return rawInput;
        })();

  const ivBytes =
    cipherMode === "CBC" ? parseIv(req.iv, false) ?? new Uint8Array(randomBytes(16)) : undefined;

  const { roundKeysBytes, trace: keyExpansion } = expandKey(keyBytes, "encrypt");
  const roundKeyMatrices = roundKeysBytes.map((rk) => bytesToByteMatrix(rk));

  const blockCount = padded.length / 16;
  const out = new Uint8Array(padded.length);
  let firstBlockRounds: Round[] = [];
  let prevBlock = ivBytes;

  for (let b = 0; b < blockCount; b++) {
    const plainBlock = padded.slice(b * 16, (b + 1) * 16);
    const blockIn =
      cipherMode === "CBC" && prevBlock ? xorBlocks(plainBlock, prevBlock) : plainBlock;
    const { outBlock, rounds } = encryptSingleBlock(
      blockIn,
      roundKeyMatrices,
      roundKeysBytes,
      b === 0,
    );
    out.set(outBlock, b * 16);
    if (b === 0) firstBlockRounds = rounds;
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
      outputHex: bytesToHex(out),
      outputBase64: bytesToBase64(out),
      firstBlockHex: bytesToHex(out.slice(0, 16)),
    },
    keyExpansion,
    rounds: filterTraceRounds(firstBlockRounds, traceScope),
  };
}

/** Decrypt ciphertext with AES-128 and return plaintext + first-block step trace. */
export function decryptAes128(req: AesDecryptRequest): AesTraceResponse {
  const { cipherMode, padding, traceScope } = resolveCipherOptions(
    req.cipherMode,
    req.padding,
    req.traceScope,
  );
  const keyBytes = parseKey(req.key, req.keyFormat);
  const cipherBytes =
    req.inputFormat === "hex" ? hexToBytes(req.input, "input") : base64ToBytes(req.input);

  if (cipherBytes.length === 0 || cipherBytes.length % 16 !== 0) {
    throw new CryptoInputError(
      "INVALID_BLOCK_LENGTH",
      "Panjang ciphertext AES-128 harus kelipatan 16 byte (minimal 16 byte).",
    );
  }

  const ivBytes = cipherMode === "CBC" ? parseIv(req.iv, true) : undefined;

  const { roundKeysBytes, trace: keyExpansion } = expandKey(keyBytes, "decrypt");
  const roundKeyMatrices = roundKeysBytes.map((rk) => bytesToByteMatrix(rk));

  const blockCount = cipherBytes.length / 16;
  const rawPlain = new Uint8Array(cipherBytes.length);
  let firstBlockRounds: Round[] = [];
  let prevCipher = ivBytes;

  for (let b = 0; b < blockCount; b++) {
    const cipherBlock = cipherBytes.slice(b * 16, (b + 1) * 16);
    const { outBlock, rounds } = decryptSingleBlock(
      cipherBlock,
      roundKeyMatrices,
      roundKeysBytes,
      b === 0,
    );
    const plainBlock =
      cipherMode === "CBC" && prevCipher ? xorBlocks(outBlock, prevCipher) : outBlock;
    rawPlain.set(plainBlock, b * 16);
    if (b === 0) firstBlockRounds = rounds;
    prevCipher = cipherBlock;
  }

  const finalPlain = padding === "pkcs7" ? removePkcs7(rawPlain) : rawPlain;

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
      outputHex: bytesToHex(finalPlain),
      outputUtf8: bytesToUtf8Strict(finalPlain),
      outputBase64: bytesToBase64(finalPlain),
      firstBlockHex: bytesToHex(rawPlain.slice(0, 16)),
    },
    keyExpansion,
    rounds: filterTraceRounds(firstBlockRounds, traceScope),
  };
}
