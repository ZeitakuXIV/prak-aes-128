import {
  decryptAes128 as decrypt,
  encryptAes128 as encrypt,
} from "../crypto/aes128";
import { CryptoInputError } from "../crypto/state";
import type {
  AesDecryptRequest,
  AesEncryptRequest,
  AesTraceResponse,
} from "../crypto/types";

export { CryptoInputError as AesClientError };

export interface AesClientResult {
  data: AesTraceResponse;
}

export const NIST_VECTOR = {
  plaintextHex: "00112233445566778899aabbccddeeff",
  keyHex: "000102030405060708090a0b0c0d0e0f",
  ciphertextHex: "69c4e0d86a7b0430d8cdb78070b4c55a",
} as const;

export async function encryptAes128(
  payload: AesEncryptRequest,
  signal?: AbortSignal,
): Promise<AesClientResult> {
  signal?.throwIfAborted();
  return { data: encrypt(payload) };
}

export async function decryptAes128(
  payload: AesDecryptRequest,
  signal?: AbortSignal,
): Promise<AesClientResult> {
  signal?.throwIfAborted();
  return { data: decrypt(payload) };
}
