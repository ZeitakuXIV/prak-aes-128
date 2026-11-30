"use client";

import { useState } from "react";
import {
  ArrowLeftRight,
  CheckCircle2,
  Copy,
  Dices,
  KeyRound,
  Lock,
  RotateCcw,
  Sparkles,
  Unlock,
} from "lucide-react";
import type {
  AesTraceResponse,
  CipherMode,
  PaddingScheme,
} from "@/lib/crypto/types";
import type { SimulatorMode } from "./HeroModeSwitcher";

export type EncryptInputFormat = "hex" | "utf8";
export type DecryptInputFormat = "hex" | "base64";
export type KeyFormat = "hex" | "utf8";

export interface RoundTripStatus {
  verified: boolean;
  message: string;
  verifiedHex?: string;
}

export interface NistVerificationStatus {
  expectedHex: string;
  matched: boolean;
}

interface ControlOutputDeckProps {
  mode: SimulatorMode;
  inputValue: string;
  inputFormat: EncryptInputFormat | DecryptInputFormat;
  keyValue: string;
  keyFormat: KeyFormat;
  cipherMode: CipherMode;
  padding: PaddingScheme;
  ivValue: string;
  inputError: string | null;
  keyError: string | null;
  ivError: string | null;
  apiError: string | null;
  isLoading: boolean;
  trace: AesTraceResponse | null;
  roundTrip: RoundTripStatus | null;
  nistCheck: NistVerificationStatus | null;
  onInputChange: (val: string) => void;
  onInputFormatChange: (fmt: EncryptInputFormat | DecryptInputFormat) => void;
  onKeyChange: (val: string) => void;
  onKeyFormatChange: (fmt: KeyFormat) => void;
  onCipherModeChange: (mode: CipherMode) => void;
  onPaddingChange: (padding: PaddingScheme) => void;
  onIvChange: (val: string) => void;
  onGenerateIv: () => void;
  onSubmit: () => void;
  onRoundTripTest: () => void;
  onFillNist: () => void;
  onReset: () => void;
}

function formatHexGroups(hex: string): string {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  return clean.match(/.{1,4}/g)?.join(" ") ?? clean;
}

function countBytes(value: string, format: string): number {
  if (!value) return 0;
  if (format === "hex") {
    const clean = value.replace(/\s+/g, "");
    return Math.floor(clean.length / 2);
  }
  if (format === "base64") {
    try {
      return atob(value.trim()).length;
    } catch {
      return 0;
    }
  }
  return new TextEncoder().encode(value).length;
}

export function ControlOutputDeck({
  mode,
  inputValue,
  inputFormat,
  keyValue,
  keyFormat,
  cipherMode,
  padding,
  ivValue,
  inputError,
  keyError,
  ivError,
  apiError,
  isLoading,
  trace,
  roundTrip,
  nistCheck,
  onInputChange,
  onInputFormatChange,
  onKeyChange,
  onKeyFormatChange,
  onCipherModeChange,
  onPaddingChange,
  onIvChange,
  onGenerateIv,
  onSubmit,
  onRoundTripTest,
  onFillNist,
  onReset,
}: ControlOutputDeckProps) {
  const [copied, setCopied] = useState(false);
  const isEncrypt = mode === "encrypt";

  const keyBytes = countBytes(keyValue, keyFormat);
  const isKeyValidLength =
    keyFormat === "hex"
      ? /^[0-9a-fA-F]{32}$/.test(keyValue.replace(/\s+/g, ""))
      : keyBytes === 16;

  const cleanInputLen = inputValue.replace(/\s+/g, "").length;
  const inputBytes = countBytes(inputValue, inputFormat);
  const formatOptions: Array<{
    value: EncryptInputFormat | DecryptInputFormat;
    label: string;
  }> = isEncrypt
    ? [
        { value: "hex", label: "Hexadecimal" },
        { value: "utf8", label: "UTF-8 Text" },
      ]
    : [
        { value: "hex", label: "Hexadecimal" },
        { value: "base64", label: "Base64" },
      ];

  const handleCopy = async () => {
    if (!trace?.result.outputHex) return;
    try {
      await navigator.clipboard.writeText(trace.result.outputHex);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <section
      id="simulator"
      className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch"
    >
      {/* Left Column (~60% / 7 cols): Konfigurasi Input */}
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit();
        }}
        className="glass-card px-6 py-[22px] lg:col-span-7 flex flex-col justify-between gap-4 min-w-0"
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-[18px] font-semibold tracking-[-0.015em] text-[#1D1D1F]">
              {isEncrypt ? "Konfigurasi Input" : "Konfigurasi Input Dekripsi"}
            </h2>

            <div className="inline-flex rounded-full bg-[#1D1D1F]/[0.05] p-[3px]">
              {formatOptions.map((opt) => {
                const active = inputFormat === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => onInputFormatChange(opt.value)}
                    className={`rounded-full px-3 py-1 text-[12px] transition-colors cursor-pointer ${
                      active
                        ? "bg-white font-semibold text-[#1D1D1F] shadow-[0_2px_4px_rgba(0,0,0,0.06)]"
                        : "font-medium text-[#6E6E73] hover:text-[#1D1D1F]"
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Data Block Input */}
          <div>
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <label
                htmlFor="aes-data-input"
                className="text-[12px] font-semibold text-[#1D1D1F]"
              >
                {isEncrypt
                  ? "Plaintext (128-bit / 16 Bytes)"
                  : "Ciphertext (128-bit / 16 Bytes)"}
              </label>
              <span className="font-mono text-[11px] font-medium text-[#6E6E73] tabular-nums">
                {inputFormat === "hex"
                  ? `${cleanInputLen} / 32 hex chars`
                  : `${inputBytes} byte`}
              </span>
            </div>
            <input
              id="aes-data-input"
              type="text"
              value={inputValue}
              onChange={(e) => onInputChange(e.target.value)}
              placeholder={
                inputFormat === "hex"
                  ? "0011 2233 4455 6677 8899 AABB CCDD EEFF"
                  : isEncrypt
                    ? "Halo Kriptografi!"
                    : "acTg2Gp7BDDYzbeAcLTFWg=="
              }
              spellCheck={false}
              className={`w-full rounded-[12px] border-[1.5px] bg-white/90 px-3.5 py-3 font-mono text-[14px] font-medium text-[#1D1D1F] placeholder:text-[#A1A1A6] shadow-[inset_0_1px_3px_rgba(0,0,0,0.03)] focus:outline-none focus:ring-2 transition-colors ${
                inputError
                  ? "border-red-500/60 focus:ring-red-500/20"
                  : "border-[#0071E3]/35 focus:border-[#0071E3] focus:ring-[#0071E3]/20"
              }`}
            />
            {inputError ? (
              <p role="alert" className="mt-1.5 text-[12px] text-red-600">
                {inputError}
              </p>
            ) : null}
          </div>

          {/* Cipher Key Input */}
          <div>
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="aes-key-input"
                className="flex items-center gap-1.5 text-[12px] font-semibold text-[#1D1D1F]"
              >
                <KeyRound
                  className="h-[13px] w-[13px] text-[#0071E3]"
                  aria-hidden="true"
                />
                <span>Cipher Key (128-bit)</span>
              </label>

              <div className="flex items-center gap-2">
                {isKeyValidLength && !keyError ? (
                  <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#0066CC]">
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {isEncrypt
                        ? "Valid · 11 Round Keys (K0–K10)"
                        : "Valid · Urutan Invers K10 → K0"}
                    </span>
                  </span>
                ) : (
                  <span className="font-mono text-[11px] text-[#6E6E73] tabular-nums">
                    {keyBytes}/16 byte
                  </span>
                )}

                <div className="inline-flex rounded-full bg-[#1D1D1F]/[0.05] p-[2px]">
                  {(["hex", "utf8"] as KeyFormat[]).map((fmt) => (
                    <button
                      key={fmt}
                      type="button"
                      onClick={() => onKeyFormatChange(fmt)}
                      className={`rounded-full px-2 py-0.5 text-[10px] font-medium uppercase transition-colors cursor-pointer ${
                        keyFormat === fmt
                          ? "bg-white text-[#1D1D1F] shadow-xs"
                          : "text-[#6E6E73] hover:text-[#1D1D1F]"
                      }`}
                    >
                      {fmt}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <input
              id="aes-key-input"
              type="text"
              value={keyValue}
              onChange={(e) => onKeyChange(e.target.value)}
              placeholder={
                keyFormat === "hex"
                  ? "0001 0203 0405 0607 0809 0A0B 0C0D 0E0F"
                  : "Tepat 16 byte teks UTF-8"
              }
              spellCheck={false}
              className={`w-full rounded-[12px] border bg-white/90 px-3.5 py-3 font-mono text-[14px] font-medium text-[#1D1D1F] placeholder:text-[#A1A1A6] shadow-[inset_0_1px_3px_rgba(0,0,0,0.03)] focus:outline-none focus:ring-2 transition-colors ${
                keyError
                  ? "border-red-500/60 focus:ring-red-500/20"
                  : "border-[#1D1D1F]/10 focus:border-[#0071E3] focus:ring-[#0071E3]/20"
              }`}
            />
            {keyError ? (
              <p role="alert" className="mt-1.5 text-[12px] text-red-600">
                {keyError}
              </p>
            ) : null}
          </div>

          {/* Mode Operasi & Padding */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex items-center justify-between gap-2 rounded-[12px] border border-[#1D1D1F]/[0.07] bg-white/60 px-3.5 py-2">
              <span className="text-[12px] font-semibold text-[#1D1D1F]">
                Mode Operasi
              </span>
              <div className="inline-flex rounded-full bg-[#1D1D1F]/[0.05] p-[2px]">
                {(["ECB", "CBC"] as CipherMode[]).map((cm) => (
                  <button
                    key={cm}
                    type="button"
                    onClick={() => onCipherModeChange(cm)}
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold transition-colors cursor-pointer ${
                      cipherMode === cm
                        ? "bg-white text-[#1D1D1F] shadow-xs"
                        : "text-[#6E6E73] hover:text-[#1D1D1F]"
                    }`}
                  >
                    {cm}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 rounded-[12px] border border-[#1D1D1F]/[0.07] bg-white/60 px-3.5 py-2">
              <span className="text-[12px] font-semibold text-[#1D1D1F]">
                Padding
              </span>
              <div className="inline-flex rounded-full bg-[#1D1D1F]/[0.05] p-[2px]">
                {(
                  [
                    { value: "none", label: "None" },
                    { value: "pkcs7", label: "PKCS#7" },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => onPaddingChange(opt.value)}
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold transition-colors cursor-pointer ${
                      padding === opt.value
                        ? "bg-white text-[#1D1D1F] shadow-xs"
                        : "text-[#6E6E73] hover:text-[#1D1D1F]"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* IV Input (CBC Mode only) */}
          {cipherMode === "CBC" ? (
            <div>
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="aes-iv-input"
                  className="text-[12px] font-semibold text-[#1D1D1F]"
                >
                  Initialization Vector / IV (128-bit Hex)
                  {isEncrypt ? (
                    <span className="ml-1.5 font-normal text-[#6E6E73]">
                      (opsional, kosong = acak CSPRNG)
                    </span>
                  ) : null}
                </label>

                {isEncrypt ? (
                  <button
                    type="button"
                    onClick={onGenerateIv}
                    className="inline-flex items-center gap-1 rounded-full bg-[#0071E3]/10 px-2.5 py-0.5 text-[11px] font-semibold text-[#0066CC] transition-colors hover:bg-[#0071E3]/18 cursor-pointer"
                  >
                    <Dices className="h-3 w-3" aria-hidden="true" />
                    <span>Acak IV</span>
                  </button>
                ) : null}
              </div>

              <input
                id="aes-iv-input"
                type="text"
                value={ivValue}
                onChange={(e) => onIvChange(e.target.value)}
                placeholder="0102 0304 0506 0708 090A 0B0C 0D0E 0F10"
                spellCheck={false}
                className={`w-full rounded-[12px] border bg-white/90 px-3.5 py-2.5 font-mono text-[13.5px] font-medium text-[#1D1D1F] placeholder:text-[#A1A1A6] shadow-[inset_0_1px_3px_rgba(0,0,0,0.03)] focus:outline-none focus:ring-2 transition-colors ${
                  ivError
                    ? "border-red-500/60 focus:ring-red-500/20"
                    : "border-[#1D1D1F]/10 focus:border-[#0071E3] focus:ring-[#0071E3]/20"
                }`}
              />
              {ivError ? (
                <p role="alert" className="mt-1.5 text-[12px] text-red-600">
                  {ivError}
                </p>
              ) : null}
            </div>
          ) : null}

          {apiError ? (
            <div
              role="alert"
              className="rounded-[12px] border border-red-500/25 bg-red-500/[0.07] px-3.5 py-2.5 text-[12.5px] text-red-700"
            >
              {apiError}
            </div>
          ) : null}
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center gap-2.5 pt-1">
          <button
            type="submit"
            disabled={isLoading}
            className="btn-apple-primary inline-flex items-center justify-center gap-2 px-5 py-2.5 text-[13px] font-semibold cursor-pointer disabled:opacity-60"
          >
            {isEncrypt ? (
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Unlock className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>
              {isLoading
                ? "Memproses..."
                : isEncrypt
                  ? "Enkripsi Sekarang"
                  : "Dekripsi Sekarang"}
            </span>
          </button>

          <button
            type="button"
            onClick={onRoundTripTest}
            disabled={isLoading || !trace}
            className="btn-apple-secondary inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-[13px] font-medium cursor-pointer disabled:opacity-50"
          >
            <ArrowLeftRight
              className="h-3.5 w-3.5 text-[#0066CC]"
              aria-hidden="true"
            />
            <span>{isEncrypt ? "Uji Dekripsi" : "Uji Enkripsi"}</span>
          </button>

          <button
            type="button"
            onClick={onFillNist}
            disabled={isLoading}
            className="btn-apple-secondary inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-[13px] font-medium cursor-pointer"
          >
            <Sparkles
              className="h-3.5 w-3.5 text-[#0066CC]"
              aria-hidden="true"
            />
            <span>Vektor NIST</span>
          </button>

          <button
            type="button"
            onClick={onReset}
            disabled={isLoading}
            className="inline-flex items-center justify-center gap-1.5 rounded-full px-3.5 py-2.5 text-[13px] font-medium text-[#6E6E73] transition-colors hover:bg-[#1D1D1F]/[0.05] hover:text-[#1D1D1F] cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Reset</span>
          </button>
        </div>
      </form>

      {/* Right Column (~40% / 5 cols): Dark Pro Output Card */}
      {(() => {
        const hasOutput = Boolean(trace && inputValue.trim());
        return (
          <div className="dark-pro-card px-6 py-[22px] lg:col-span-5 flex flex-col justify-between text-white min-w-0">
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-3">
                <span className="font-mono text-[11px] font-medium uppercase tracking-[0.8px] text-[#A1A1A6]">
                  {isEncrypt
                    ? "HASIL ENKRIPSI · CIPHERTEXT"
                    : "HASIL DEKRIPSI · PLAINTEXT PULIH"}
                </span>

                {hasOutput ? (
                  <button
                    type="button"
                    onClick={handleCopy}
                    className="inline-flex items-center gap-1.5 rounded-full border border-white/14 bg-white/[0.08] px-3 py-1 text-[11.5px] font-medium text-white transition-colors hover:bg-white/[0.15] cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <CheckCircle2
                          className="h-3.5 w-3.5 text-[#2997FF]"
                          aria-hidden="true"
                        />
                        <span>Tersalin</span>
                      </>
                    ) : (
                      <>
                        <Copy
                          className="h-3.5 w-3.5 text-[#A1A1A6]"
                          aria-hidden="true"
                        />
                        <span>Salin</span>
                      </>
                    )}
                  </button>
                ) : null}
              </div>

              {hasOutput && trace ? (
                <>
                  {/* Main Hex Output */}
                  <div className="font-mono text-[20px] sm:text-[22px] font-semibold leading-[1.45] tracking-[0.5px] text-white tabular-nums break-words">
                    {formatHexGroups(trace.result.outputHex)}
                  </div>

                  {!isEncrypt && trace.result.outputUtf8 !== undefined && trace.result.outputUtf8 !== null ? (
                    <div className="text-[12px] text-[#A1A1A6]">
                      UTF-8:{" "}
                      <span className="font-mono text-white/90 break-all">
                        {trace.result.outputUtf8}
                      </span>
                    </div>
                  ) : null}

                  {trace.meta.ivHex ? (
                    <div className="text-[12px] text-[#A1A1A6]">
                      IV (CBC):{" "}
                      <span className="font-mono text-white/90 tabular-nums break-all">
                        {formatHexGroups(trace.meta.ivHex)}
                      </span>
                    </div>
                  ) : null}

                  <div className="h-px bg-white/10" />

                  {nistCheck ? (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10.5px] font-medium uppercase tracking-[0.7px] text-[#A1A1A6]">
                          STANDAR NIST FIPS-197 (APPENDIX B)
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 text-[11.5px] font-semibold ${
                            nistCheck.matched ? "text-[#2997FF]" : "text-red-400"
                          }`}
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>
                            {nistCheck.matched ? "Identik 100%" : "Tidak Sesuai"}
                          </span>
                        </span>
                      </div>
                      <div className="rounded-[10px] border border-white/10 bg-black/35 px-3.5 py-2 font-mono text-[12px] text-white/80 tabular-nums break-words">
                        Target: {formatHexGroups(nistCheck.expectedHex)}
                      </div>
                    </div>
                  ) : null}

                  {/* Round-trip Verification Block */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10.5px] font-medium uppercase tracking-[0.7px] text-[#A1A1A6]">
                        {isEncrypt
                          ? "VERIFIKASI DEKRIPSI (K10 → K0)"
                          : "VERIFIKASI CIPHERTEXT (K0 → K10)"}
                      </span>

                      {roundTrip ? (
                        <span
                          className={`inline-flex items-center gap-1 text-[11.5px] font-semibold ${
                            roundTrip.verified ? "text-[#2997FF]" : "text-amber-300"
                          }`}
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>
                            {roundTrip.verified ? "Cocok 100%" : "Tidak Cocok"}
                          </span>
                        </span>
                      ) : null}
                    </div>

                    <div className="rounded-[10px] border border-white/10 bg-black/35 px-3.5 py-2.5 font-mono text-[12.5px] text-white/85 tabular-nums break-words">
                      {roundTrip?.verifiedHex
                        ? formatHexGroups(roundTrip.verifiedHex)
                        : formatHexGroups(
                            inputFormat === "hex"
                              ? inputValue
                              : trace.result.firstBlockHex
                          )}
                    </div>
                  </div>
                </>
              ) : null}
            </div>

          </div>
        );
      })()}
    </section>
  );
}
