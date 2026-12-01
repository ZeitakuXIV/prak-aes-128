import { afterEach, describe, expect, it, vi } from "vitest";
import { decryptAes128, encryptAes128 } from "./aesClient";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("browser AES processing", () => {
  it("encrypts and decrypts CBC locally without sending a request", async () => {
    const fetch = vi.fn(() => {
      throw new Error("AES processing must not call fetch");
    });
    vi.stubGlobal("fetch", fetch);

    const request = {
      input: "Pesan rahasia untuk praktikum",
      inputFormat: "utf8" as const,
      key: "000102030405060708090a0b0c0d0e0f",
      keyFormat: "hex" as const,
      cipherMode: "CBC" as const,
      padding: "pkcs7" as const,
      traceScope: "all" as const,
    };
    const encrypted = await encryptAes128(request);
    expect(encrypted.data.meta.ivHex).toHaveLength(32);
    expect(encrypted.data.keyExpansion.rconTable).toHaveLength(10);
    expect(encrypted.data.rounds).toHaveLength(11);

    const ciphertext = encrypted.data.result.outputBase64;
    if (ciphertext === undefined) throw new Error("Missing Base64 ciphertext");
    const decrypted = await decryptAes128({
      ...request,
      input: ciphertext,
      inputFormat: "base64",
      iv: encrypted.data.meta.ivHex,
    });

    expect(decrypted.data.result.outputUtf8).toBe(request.input);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("validates input locally and preserves the required trace scope", async () => {
    const request = {
      input: "00112233445566778899aabbccddeeff",
      inputFormat: "hex" as const,
      key: "000102030405060708090a0b0c0d0e0f",
      keyFormat: "hex" as const,
      cipherMode: "ECB" as const,
      padding: "none" as const,
      traceScope: "required" as const,
    };
    const encrypted = await encryptAes128(request);
    expect(encrypted.data.result.outputHex).toBe("69c4e0d86a7b0430d8cdb78070b4c55a");
    expect(encrypted.data.rounds.map((round) => round.index)).toEqual([0, 1, 10]);
    await expect(decryptAes128({ ...request, input: "AB==", inputFormat: "base64" }))
      .rejects.toMatchObject({ code: "INVALID_BASE64_INPUT" });
  });
});
