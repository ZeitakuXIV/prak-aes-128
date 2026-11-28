import { NextResponse } from "next/server";
import { CryptoInputError } from "./state";
import type { AesErrorResponse, AesTraceResponse } from "./types";

function errorResponse(code: string, message: string, status = 400) {
  const payload: AesErrorResponse = { status: "error", code, message };
  return NextResponse.json(payload, { status });
}

function assertStringField(
  body: Record<string, unknown>,
  field: string,
  allowEmpty = false,
): string {
  const value = body[field];
  if (typeof value !== "string") {
    throw new CryptoInputError(
      "MISSING_FIELD",
      `Field '${field}' wajib berupa string.`,
    );
  }
  if (!allowEmpty && value.length === 0) {
    throw new CryptoInputError(
      "EMPTY_INPUT",
      `Field '${field}' tidak boleh kosong.`,
    );
  }
  return value;
}

function assertEnumField<T extends string>(
  body: Record<string, unknown>,
  field: string,
  allowed: readonly T[],
): T {
  const value = body[field];
  if (typeof value !== "string" || !allowed.includes(value as T)) {
    throw new CryptoInputError(
      "INVALID_FORMAT",
      `Field '${field}' harus salah satu dari: ${allowed.join(", ")}.`,
    );
  }
  return value as T;
}

/** Shared POST handler wrapper for AES-128 encrypt/decrypt Route Handlers. */
export async function handleAesRequest<TReq extends object>(
  request: Request,
  allowedInputFormats: readonly string[],
  handler: (req: TReq) => AesTraceResponse,
) {
  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    return errorResponse("INVALID_JSON", "Body request harus berupa JSON yang valid.");
  }

  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return errorResponse("INVALID_JSON", "Body request harus berupa objek JSON.");
  }

  const body = raw as Record<string, unknown>;

  try {
    const inputFormat = assertEnumField(body, "inputFormat", allowedInputFormats);
    assertStringField(body, "input", inputFormat === "utf8");
    assertStringField(body, "key", false);
    assertEnumField(body, "keyFormat", ["hex", "utf8"] as const);

    const result = handler(body as unknown as TReq);
    return NextResponse.json(result, { status: 200 });
  } catch (err) {
    if (err instanceof CryptoInputError) {
      return errorResponse(err.code, err.message, 400);
    }
    return errorResponse("INTERNAL_ERROR", "Terjadi kesalahan internal pada server.", 500);
  }
}
