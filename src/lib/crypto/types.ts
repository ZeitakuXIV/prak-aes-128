/** 1 byte represented as 2 lowercase/uppercase hex characters (e.g. "63"). */
export type HexByte = string;

/** 16 bytes (128 bits) represented as 32 hex characters. */
export type Hex32 = string;

/** Single row of 4 hex bytes in the AES 4x4 state matrix. */
export type MatrixRow = [HexByte, HexByte, HexByte, HexByte];

/**
 * AES 4x4 state matrix ordered as state[row][col] (column-major byte layout).
 * Frontend renders each row directly without transposing.
 */
export type Matrix4x4 = [MatrixRow, MatrixRow, MatrixRow, MatrixRow];

export type CipherMode = "ECB" | "CBC";
export type PaddingScheme = "none" | "pkcs7";
export type TraceScope = "required" | "all";

/** Request payload for POST /api/aes128/encrypt. */
export interface AesEncryptRequest {
  input: string;
  inputFormat: "hex" | "utf8";
  key: string;
  keyFormat: "hex" | "utf8";
  cipherMode?: CipherMode;
  iv?: Hex32;
  padding?: PaddingScheme;
  traceScope?: TraceScope;
}

/** Request payload for POST /api/aes128/decrypt. */
export interface AesDecryptRequest {
  input: string;
  inputFormat: "hex" | "base64";
  key: string;
  keyFormat: "hex" | "utf8";
  cipherMode?: CipherMode;
  iv?: Hex32;
  padding?: PaddingScheme;
  traceScope?: TraceScope;
}

export interface AesMeta {
  nb: 4;
  nk: 4;
  nr: 10;
  cipherMode: CipherMode;
  padding: PaddingScheme;
  blockCount: number;
  ivHex?: Hex32;
}

export interface AesResult {
  outputHex: string;
  outputUtf8?: string | null;
  outputBase64?: string;
  firstBlockHex: Hex32;
}

export interface KeyExpansionSampleSteps {
  prevWordHex: string;
  rotWordHex: string;
  subWordHex: string;
  rconHex: string;
  xorRconHex: string;
  baseWordHex: string;
  resultWordHex: string;
}

export interface RoundKeyWordXor {
  wordIndex: number;
  baseWordIndex: number;
  prevWordIndex: number;
  baseWordHex: string;
  prevWordHex: string;
  resultWordHex: string;
}

export interface RoundKeyDerivation {
  firstWordIndex: number;
  firstWordSteps: KeyExpansionSampleSteps;
  otherWords: RoundKeyWordXor[];
}

export interface RoundKeyEntry {
  round: number;
  label: string;
  keyHex: Hex32;
  matrix: Matrix4x4;
  derivation?: RoundKeyDerivation;
}

export interface RconEntry {
  round: number;
  rcByteHex: string;
  wordHex: string;
  formula: string;
}

export interface KeyExpansionTrace {
  rconTable?: RconEntry[];
  sampleWordIndex: number;
  sampleSteps: KeyExpansionSampleSteps;
  roundKeys: RoundKeyEntry[];
}

export type StepOperation =
  | "SubBytes"
  | "ShiftRows"
  | "MixColumns"
  | "AddRoundKey"
  | "InvSubBytes"
  | "InvShiftRows"
  | "InvMixColumns";

export interface Step {
  id: string;
  operation: StepOperation;
  before: Matrix4x4;
  after: Matrix4x4;
  /** Populated only for AddRoundKey steps. */
  roundKey?: Matrix4x4;
  calculations?: string[];
}

export type RoundType = "initial" | "main" | "final";

export interface Round {
  index: number;
  type: RoundType;
  label: string;
  roundKeyHex: Hex32;
  roundKeyMatrix: Matrix4x4;
  steps: Step[];
}

/** Success response returned by /api/aes128/encrypt and /api/aes128/decrypt. */
export interface AesTraceResponse {
  mode: "encrypt" | "decrypt";
  algorithm: "AES-128";
  status: "success";
  meta: AesMeta;
  result: AesResult;
  keyExpansion: KeyExpansionTrace;
  rounds: Round[];
}

/** Error response returned on invalid inputs or parameters (HTTP 400). */
export interface AesErrorResponse {
  status: "error";
  code: string;
  message: string;
}

export type AesApiResponse = AesTraceResponse | AesErrorResponse;
