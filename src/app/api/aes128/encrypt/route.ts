import { encryptAes128 } from "@/lib/crypto/aes128";
import { handleAesRequest } from "@/lib/crypto/httpHandler";
import type { AesEncryptRequest } from "@/lib/crypto/types";

export async function POST(request: Request) {
  return handleAesRequest<AesEncryptRequest>(
    request,
    ["hex", "utf8"] as const,
    encryptAes128,
  );
}
