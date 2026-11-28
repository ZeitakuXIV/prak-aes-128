import { decryptAes128 } from "@/lib/crypto/aes128";
import { handleAesRequest } from "@/lib/crypto/httpHandler";
import type { AesDecryptRequest } from "@/lib/crypto/types";

export async function POST(request: Request) {
  return handleAesRequest<AesDecryptRequest>(
    request,
    ["hex", "base64"] as const,
    decryptAes128,
  );
}
