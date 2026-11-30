import { buildRconTable, RCON, SBOX } from "./gf256";
import {
  byteMatrixToHexMatrix,
  bytesToByteMatrix,
  bytesToHex,
  CryptoInputError,
} from "./state";
import type {
  KeyExpansionSampleSteps,
  KeyExpansionTrace,
  RoundKeyDerivation,
  RoundKeyEntry,
  RoundKeyWordXor,
} from "./types";

type Word4 = [number, number, number, number];

function rotWord(word: Word4): Word4 {
  return [word[1], word[2], word[3], word[0]];
}

function subWord(word: Word4): Word4 {
  return [SBOX[word[0]], SBOX[word[1]], SBOX[word[2]], SBOX[word[3]]];
}

function xorWords(a: Word4, b: Word4): Word4 {
  return [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]];
}

function wordToHex(word: Word4): string {
  return bytesToHex(Uint8Array.from(word));
}

function roundKeyLabel(round: number, mode: "encrypt" | "decrypt"): string {
  if (round === 0) {
    return mode === "encrypt"
      ? "K0 (Init Enkripsi / Final Dekripsi)"
      : "K0 (Final Dekripsi)";
  }
  if (round === 10) {
    return mode === "encrypt"
      ? "K10 (Final Enkripsi / Init Dekripsi)"
      : "K10 (Init Dekripsi)";
  }
  return `K${round} (Ronde ${round} ${mode === "encrypt" ? "Enkripsi" : "Dekripsi"})`;
}

export interface ExpandedKeyResult {
  roundKeysBytes: Uint8Array[];
  trace: KeyExpansionTrace;
}

/**
 * Expand a 16-byte AES-128 key into 11 round keys (44 4-byte words) per FIPS-197 Algorithm 2,
 * capturing the w[4] derivation steps for the UI trace panel.
 */
export function expandKey(
  keyBytes: Uint8Array,
  mode: "encrypt" | "decrypt" = "encrypt",
): ExpandedKeyResult {
  if (keyBytes.length !== 16) {
    throw new CryptoInputError(
      "INVALID_KEY_LENGTH",
      "Key AES-128 harus tepat 16 byte (32 karakter hex atau 16 byte UTF-8).",
    );
  }

  const words: Word4[] = [];
  for (let i = 0; i < 4; i++) {
    words.push([
      keyBytes[i * 4],
      keyBytes[i * 4 + 1],
      keyBytes[i * 4 + 2],
      keyBytes[i * 4 + 3],
    ]);
  }

  let sampleSteps: KeyExpansionSampleSteps | null = null;
  const firstWordStepsByRound = new Map<number, KeyExpansionSampleSteps>();
  const otherWordsByRound = new Map<number, RoundKeyWordXor[]>();

  for (let i = 4; i < 44; i++) {
    const prev = words[i - 1];
    const base = words[i - 4];
    let temp: Word4 = [...prev] as Word4;
    const roundIdx = Math.floor(i / 4);

    if (i % 4 === 0) {
      const rotated = rotWord(prev);
      const subbed = subWord(rotated);
      const rconWord: Word4 = [RCON[roundIdx], 0, 0, 0];
      const xorRcon = xorWords(subbed, rconWord);
      temp = xorRcon;

      const nextWord = xorWords(base, temp);
      words.push(nextWord);

      const steps: KeyExpansionSampleSteps = {
        prevWordHex: wordToHex(prev),
        rotWordHex: wordToHex(rotated),
        subWordHex: wordToHex(subbed),
        rconHex: wordToHex(rconWord),
        xorRconHex: wordToHex(xorRcon),
        baseWordHex: wordToHex(base),
        resultWordHex: wordToHex(nextWord),
      };
      firstWordStepsByRound.set(roundIdx, steps);

      if (i === 4) {
        sampleSteps = steps;
      }
    } else {
      const nextWord = xorWords(base, temp);
      words.push(nextWord);
      const list = otherWordsByRound.get(roundIdx) ?? [];
      list.push({
        wordIndex: i,
        baseWordIndex: i - 4,
        prevWordIndex: i - 1,
        baseWordHex: wordToHex(base),
        prevWordHex: wordToHex(prev),
        resultWordHex: wordToHex(nextWord),
      });
      otherWordsByRound.set(roundIdx, list);
    }
  }

  const roundKeysBytes: Uint8Array[] = [];
  const roundKeys: RoundKeyEntry[] = [];

  for (let r = 0; r <= 10; r++) {
    const rkBytes = new Uint8Array(16);
    for (let w = 0; w < 4; w++) {
      const word = words[r * 4 + w];
      rkBytes.set(word, w * 4);
    }
    roundKeysBytes.push(rkBytes);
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
      label: roundKeyLabel(r, mode),
      keyHex: bytesToHex(rkBytes),
      matrix: byteMatrixToHexMatrix(bytesToByteMatrix(rkBytes)),
      ...(derivation ? { derivation } : {}),
    });
  }

  return {
    roundKeysBytes,
    trace: {
      sampleWordIndex: 4,
      sampleSteps: sampleSteps!,
      roundKeys,
      rconTable: buildRconTable(),
    },
  };
}
