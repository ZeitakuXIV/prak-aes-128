import { createCipheriv, createDecipheriv } from "node:crypto";
import { describe, expect, it } from "vitest";
import { decryptAes128, encryptAes128 } from "./aes128";
import { gmul, INV_SBOX, SBOX, xtime } from "./gf256";
import { CryptoInputError } from "./state";

const FIPS_PLAINTEXT = "00112233445566778899aabbccddeeff";
const FIPS_KEY = "000102030405060708090a0b0c0d0e0f";
const FIPS_CIPHERTEXT = "69c4e0d86a7b0430d8cdb78070b4c55a";

describe("GF(2^8) arithmetic and S-Box", () => {
  it("matches FIPS-197 Section 4.2.1 multiplication examples", () => {
    expect(xtime(0x57)).toBe(0xae);
    expect(xtime(0xae)).toBe(0x47);
    expect(gmul(0x57, 0x83)).toBe(0xc1);
    expect(gmul(0x57, 0x13)).toBe(0xfe);
  });

  it("has bijective SBOX and INV_SBOX", () => {
    for (let i = 0; i < 256; i++) {
      expect(INV_SBOX[SBOX[i]]).toBe(i);
    }
  });
});

describe("AES-128 FIPS-197 Appendix B test vector", () => {
  it("encrypts and captures exact Key Expansion & Round 0, 1, 10 matrices", () => {
    const res = encryptAes128({
      input: "0011 2233 4455 6677 8899 AABB CCDD EEFF",
      inputFormat: "hex",
      key: "0001 0203 0405 0607 0809 0a0b 0c0d 0e0f",
      keyFormat: "hex",
      cipherMode: "ECB",
      padding: "none",
      traceScope: "all",
    });

    expect(res.status).toBe("success");
    expect(res.result.outputHex).toBe(FIPS_CIPHERTEXT);
    expect(res.result.firstBlockHex).toBe(FIPS_CIPHERTEXT);
    expect(res.meta).toEqual({
      nb: 4,
      nk: 4,
      nr: 10,
      cipherMode: "ECB",
      padding: "none",
      blockCount: 1,
    });

    expect(res.keyExpansion.sampleWordIndex).toBe(4);
    expect(res.keyExpansion.sampleSteps).toEqual({
      prevWordHex: "0c0d0e0f",
      rotWordHex: "0d0e0f0c",
      subWordHex: "d7ab76fe",
      rconHex: "01000000",
      xorRconHex: "d6ab76fe",
      baseWordHex: "00010203",
      resultWordHex: "d6aa74fd",
    });
    expect(res.keyExpansion.roundKeys).toHaveLength(11);
    const { rconTable, roundKeys } = res.keyExpansion;
    expect(rconTable?.map(({ rcByteHex }) => rcByteHex)).toEqual([
      "01", "02", "04", "08", "10", "20", "40", "80", "1b", "36",
    ]);
    expect(rconTable?.[8]).toEqual({
      round: 9,
      rcByteHex: "1b",
      wordHex: "1b000000",
      formula: "xtime(80) = 1b",
    });
    for (const entry of roundKeys.slice(1)) {
      expect(entry.derivation?.firstWordIndex).toBe(entry.round * 4);
      expect(entry.derivation?.firstWordSteps.rconHex).toBe(rconTable?.[entry.round - 1].wordHex);
      expect(entry.derivation?.otherWords).toHaveLength(3);
    }
    expect(roundKeys[10].derivation?.firstWordSteps.rconHex).toBe("36000000");
    expect(res.keyExpansion.roundKeys[10].keyHex).toBe(
      "13111d7fe3944a17f307a78b4d2b30c5",
    );

    expect(res.rounds).toHaveLength(11);
    for (const { steps } of res.rounds) {
      for (const step of steps) {
        expect(step.calculations).toHaveLength(step.operation.endsWith("ShiftRows") ? 4 : 16);
      }
    }
    expect(res.rounds[0].steps[0].after).toEqual([
      ["00", "40", "80", "c0"],
      ["10", "50", "90", "d0"],
      ["20", "60", "a0", "e0"],
      ["30", "70", "b0", "f0"],
    ]);
    expect(res.rounds[1].steps[0].after).toEqual([
      ["63", "09", "cd", "ba"],
      ["ca", "53", "60", "70"],
      ["b7", "d0", "e0", "e1"],
      ["04", "51", "e7", "8c"],
    ]);
    expect(res.rounds[1].steps[3].after).toEqual([
      ["89", "85", "2d", "cb"],
      ["d8", "5a", "18", "12"],
      ["10", "ce", "43", "8f"],
      ["e8", "68", "d8", "e4"],
    ]);
    expect(res.rounds[10].steps[2].after).toEqual([
      ["69", "6a", "d8", "70"],
      ["c4", "7b", "cd", "b4"],
      ["e0", "04", "b7", "c5"],
      ["d8", "30", "80", "5a"],
    ]);
  });

  it("filters rounds when traceScope is 'required'", () => {
    const res = encryptAes128({
      input: FIPS_PLAINTEXT,
      inputFormat: "hex",
      key: FIPS_KEY,
      keyFormat: "hex",
      padding: "none",
      traceScope: "required",
    });

    expect(res.rounds.map((r) => r.index)).toEqual([0, 1, 10]);
  });

  it("decrypts FIPS-197 ciphertext back to original plaintext", () => {
    const dec = decryptAes128({
      input: FIPS_CIPHERTEXT,
      inputFormat: "hex",
      key: FIPS_KEY,
      keyFormat: "hex",
      cipherMode: "ECB",
      padding: "none",
      traceScope: "all",
    });

    expect(dec.result.outputHex).toBe(FIPS_PLAINTEXT);
    expect(dec.rounds).toHaveLength(11);
    for (const { steps } of dec.rounds) {
      for (const step of steps) {
        expect(step.calculations).toHaveLength(step.operation.endsWith("ShiftRows") ? 4 : 16);
      }
    }
    expect(dec.rounds[0].roundKeyHex).toBe("13111d7fe3944a17f307a78b4d2b30c5");
    expect(dec.rounds[10].steps[2].after).toEqual([
      ["00", "44", "88", "cc"],
      ["11", "55", "99", "dd"],
      ["22", "66", "aa", "ee"],
      ["33", "77", "bb", "ff"],
    ]);
  });
});

describe("AES-128 multi-block ECB & CBC with PKCS#7 (verified against node:crypto oracle)", () => {
  const keyUtf8 = "kunci-aes-128-ku";
  const ivHex = "0102030405060708090a0b0c0d0e0f10";

  it("matches node:crypto AES-128-ECB for multi-block UTF-8 and empty string", () => {
    for (const text of ["", "abc", "teks tepat 16 bt", "Praktikum Kriptografi AES-128 Next.js!"]) {
      const enc = encryptAes128({
        input: text,
        inputFormat: "utf8",
        key: keyUtf8,
        keyFormat: "utf8",
        cipherMode: "ECB",
        padding: "pkcs7",
      });

      const oracle = createCipheriv("aes-128-ecb", Buffer.from(keyUtf8, "utf8"), null);
      const expectedHex = Buffer.concat([
        oracle.update(text, "utf8"),
        oracle.final(),
      ]).toString("hex");

      expect(enc.result.outputHex).toBe(expectedHex);

      const dec = decryptAes128({
        input: enc.result.outputBase64!,
        inputFormat: "base64",
        key: keyUtf8,
        keyFormat: "utf8",
        cipherMode: "ECB",
        padding: "pkcs7",
      });
      expect(dec.result.outputUtf8).toBe(text);
    }
  });

  it("matches node:crypto AES-128-CBC and supports auto-generated IV", () => {
    const text = "Ini pesan panjang untuk pengujian CBC multi-blok AES-128!";
    const enc = encryptAes128({
      input: text,
      inputFormat: "utf8",
      key: keyUtf8,
      keyFormat: "utf8",
      cipherMode: "CBC",
      iv: ivHex,
      padding: "pkcs7",
    });

    const oracle = createCipheriv(
      "aes-128-cbc",
      Buffer.from(keyUtf8, "utf8"),
      Buffer.from(ivHex, "hex"),
    );
    const expectedHex = Buffer.concat([
      oracle.update(text, "utf8"),
      oracle.final(),
    ]).toString("hex");

    expect(enc.result.outputHex).toBe(expectedHex);
    expect(enc.meta.ivHex).toBe(ivHex);

    const encRandomIv = encryptAes128({
      input: text,
      inputFormat: "utf8",
      key: keyUtf8,
      keyFormat: "utf8",
      cipherMode: "CBC",
      padding: "pkcs7",
    });
    expect(encRandomIv.meta.ivHex).toMatch(/^[0-9a-f]{32}$/);

    const decOracle = createDecipheriv(
      "aes-128-cbc",
      Buffer.from(keyUtf8, "utf8"),
      Buffer.from(encRandomIv.meta.ivHex!, "hex"),
    );
    const plainFromOracle = Buffer.concat([
      decOracle.update(Buffer.from(encRandomIv.result.outputHex, "hex")),
      decOracle.final(),
    ]).toString("utf8");
    expect(plainFromOracle).toBe(text);

    const dec = decryptAes128({
      input: encRandomIv.result.outputHex,
      inputFormat: "hex",
      key: keyUtf8,
      keyFormat: "utf8",
      cipherMode: "CBC",
      iv: encRandomIv.meta.ivHex,
      padding: "pkcs7",
    });
    expect(dec.result.outputUtf8).toBe(text);
  });
});

describe("Input validation errors", () => {
  it("throws CryptoInputError for invalid key, hex, IV, and padding", () => {
    expect(() =>
      encryptAes128({
        input: FIPS_PLAINTEXT,
        inputFormat: "hex",
        key: "0011",
        keyFormat: "hex",
      }),
    ).toThrowError(CryptoInputError);

    expect(() =>
      encryptAes128({
        input: "zzzz",
        inputFormat: "hex",
        key: FIPS_KEY,
        keyFormat: "hex",
      }),
    ).toThrowError(CryptoInputError);

    expect(() =>
      decryptAes128({
        input: FIPS_CIPHERTEXT,
        inputFormat: "hex",
        key: FIPS_KEY,
        keyFormat: "hex",
        cipherMode: "CBC",
      }),
    ).toThrowError(CryptoInputError);

    expect(() =>
      decryptAes128({
        input: FIPS_CIPHERTEXT,
        inputFormat: "hex",
        key: FIPS_KEY,
        keyFormat: "hex",
        padding: "pkcs7",
      }),
    ).toThrowError(CryptoInputError);
  });
});
