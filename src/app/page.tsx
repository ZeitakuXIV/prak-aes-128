"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Info } from "lucide-react";
import {
  AesClientError,
  NIST_VECTOR,
  decryptAes128,
  encryptAes128,
} from "@/lib/api/aesClient";
import type { AesTraceResponse } from "@/lib/crypto/types";
import {
  ControlOutputDeck,
  type DecryptInputFormat,
  type EncryptInputFormat,
  type KeyFormat,
  type NistVerificationStatus,
  type RoundTripStatus,
} from "@/components/aes/ControlOutputDeck";
import {
  HeroModeSwitcher,
  type SimulatorMode,
} from "@/components/aes/HeroModeSwitcher";
import { ProcessStages } from "@/components/aes/ProcessStages";
import { RoundNavigator } from "@/components/aes/RoundNavigator";
import {
  ToastNotification,
  type ToastState,
} from "@/components/aes/ToastNotification";
import { TopNavbar } from "@/components/aes/TopNavbar";

function utf8ToHex(str: string): string {
  return Array.from(new TextEncoder().encode(str), (b) =>
    b.toString(16).padStart(2, "0")
  ).join("");
}

export default function HomePage() {
  const [mode, setMode] = useState<SimulatorMode>("encrypt");
  const [inputValue, setInputValue] = useState<string>(NIST_VECTOR.plaintextHex);
  const [inputFormat, setInputFormat] = useState<
    EncryptInputFormat | DecryptInputFormat
  >("hex");
  const [keyValue, setKeyValue] = useState<string>(NIST_VECTOR.keyHex);
  const [keyFormat, setKeyFormat] = useState<KeyFormat>("hex");

  const [selectedRound, setSelectedRound] = useState<number>(1);
  const [trace, setTrace] = useState<AesTraceResponse | null>(null);
  const [dataSource, setDataSource] = useState<"api" | "fallback" | null>(null);
  const [roundTrip, setRoundTrip] = useState<RoundTripStatus | null>(null);

  const [inputError, setInputError] = useState<string | null>(null);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [toast, setToast] = useState<ToastState | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showToast = useCallback(
    (type: "success" | "error", title: string, message: string) => {
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
      setToast({ id: Date.now(), type, title, message });
      toastTimerRef.current = setTimeout(() => {
        setToast(null);
      }, 4000);
    },
    []
  );

  const validateFields = useCallback(
    (
      targetMode: SimulatorMode,
      val: string,
      fmt: EncryptInputFormat | DecryptInputFormat,
      key: string,
      kFmt: KeyFormat
    ): boolean => {
      let ok = true;
      const trimmedVal = val.trim();
      const trimmedKey = key.trim();

      if (!trimmedVal) {
        setInputError("Input blok data tidak boleh kosong.");
        ok = false;
      } else if (fmt === "hex") {
        const clean = trimmedVal.replace(/\s+/g, "");
        if (!/^[0-9a-fA-F]+$/.test(clean)) {
          setInputError("Input hex hanya boleh berisi karakter 0-9 dan a-f.");
          ok = false;
        } else if (clean.length % 32 !== 0) {
          setInputError(
            "Input hex harus kelipatan 32 karakter (16 byte / 128-bit per blok)."
          );
          ok = false;
        } else {
          setInputError(null);
        }
      } else if (fmt === "base64" && targetMode === "decrypt") {
        try {
          const decoded = atob(trimmedVal);
          if (decoded.length === 0 || decoded.length % 16 !== 0) {
            setInputError(
              "Ciphertext Base64 harus mendekode ke kelipatan 16 byte."
            );
            ok = false;
          } else {
            setInputError(null);
          }
        } catch {
          setInputError("Format Base64 tidak valid.");
          ok = false;
        }
      } else {
        setInputError(null);
      }

      if (!trimmedKey) {
        setKeyError("Cipher key 128-bit tidak boleh kosong.");
        ok = false;
      } else if (kFmt === "hex") {
        const cleanKey = trimmedKey.replace(/\s+/g, "");
        if (!/^[0-9a-fA-F]{32}$/.test(cleanKey)) {
          setKeyError(
            "Cipher key hex harus tepat 32 karakter hex (16 byte / 128-bit)."
          );
          ok = false;
        } else {
          setKeyError(null);
        }
      } else {
        const len = new TextEncoder().encode(key).length;
        if (len !== 16) {
          setKeyError(
            `Cipher key UTF-8 harus tepat 16 byte (saat ini ${len} byte).`
          );
          ok = false;
        } else {
          setKeyError(null);
        }
      }

      return ok;
    },
    []
  );

  const executeAes = useCallback(
    async (
      targetMode: SimulatorMode,
      val: string,
      fmt: EncryptInputFormat | DecryptInputFormat,
      key: string,
      kFmt: KeyFormat,
      notify = false
    ) => {
      if (!validateFields(targetMode, val, fmt, key, kFmt)) {
        if (notify) {
          showToast(
            "error",
            "Input Tidak Valid",
            "Periksa kembali format blok data dan cipher key 128-bit."
          );
        }
        return;
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setIsLoading(true);
      setApiError(null);
      setRoundTrip(null);

      try {
        const cleanInput = fmt === "hex" ? val.replace(/\s+/g, "") : val;
        const cleanKey = kFmt === "hex" ? key.replace(/\s+/g, "") : key;

        const res =
          targetMode === "encrypt"
            ? await encryptAes128(
                {
                  input: cleanInput,
                  inputFormat: fmt as EncryptInputFormat,
                  key: cleanKey,
                  keyFormat: kFmt,
                  cipherMode: "ECB",
                  padding: fmt === "hex" ? "none" : "pkcs7",
                  traceScope: "all",
                },
                controller.signal
              )
            : await decryptAes128(
                {
                  input: cleanInput,
                  inputFormat: fmt as DecryptInputFormat,
                  key: cleanKey,
                  keyFormat: kFmt,
                  cipherMode: "ECB",
                  padding: "none",
                  traceScope: "all",
                },
                controller.signal
              );

        setTrace(res.data);
        setDataSource(res.source);

        if (notify) {
          showToast(
            "success",
            targetMode === "encrypt"
              ? "Enkripsi AES-128 Berhasil"
              : "Dekripsi AES-128 Berhasil",
            targetMode === "encrypt"
              ? "Ciphertext dan trace Ronde 0–10 berhasil dibuat."
              : "Plaintext berhasil dipulihkan beserta trace InvCipher."
          );
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        const msg =
          err instanceof AesClientError
            ? err.message
            : "Terjadi kesalahan saat memproses AES-128.";
        setApiError(msg);
        if (notify) {
          showToast(
            "error",
            targetMode === "encrypt" ? "Enkripsi Gagal" : "Dekripsi Gagal",
            msg
          );
        }
      } finally {
        setIsLoading(false);
      }
    },
    [validateFields, showToast]
  );

  // Run NIST FIPS-197 Appendix B test vector on initial mount
  useEffect(() => {
    const controller = new AbortController();
    abortRef.current = controller;

    (async () => {
      try {
        const res = await encryptAes128(
          {
            input: NIST_VECTOR.plaintextHex,
            inputFormat: "hex",
            key: NIST_VECTOR.keyHex,
            keyFormat: "hex",
            cipherMode: "ECB",
            padding: "none",
            traceScope: "all",
          },
          controller.signal
        );
        setTrace(res.data);
        setDataSource(res.source);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
      }
    })();

    return () => controller.abort();
  }, []);

  const handleModeChange = (nextMode: SimulatorMode) => {
    if (nextMode === mode) return;
    setMode(nextMode);
    setInputError(null);
    setKeyError(null);
    setApiError(null);
    setRoundTrip(null);

    const nextFormat: EncryptInputFormat | DecryptInputFormat = "hex";
    const nextInput =
      nextMode === "decrypt"
        ? trace?.result.outputHex ?? NIST_VECTOR.ciphertextHex
        : trace?.mode === "decrypt"
          ? trace.result.outputHex
          : NIST_VECTOR.plaintextHex;

    setInputFormat(nextFormat);
    setInputValue(nextInput);
    void executeAes(nextMode, nextInput, nextFormat, keyValue, keyFormat);
  };

  const handleRoundTripTest = async () => {
    if (!trace) return;
    setIsLoading(true);
    setApiError(null);

    try {
      const cleanKey = keyFormat === "hex" ? keyValue.replace(/\s+/g, "") : keyValue;
      if (mode === "encrypt") {
        const res = await decryptAes128({
          input: trace.result.outputHex,
          inputFormat: "hex",
          key: cleanKey,
          keyFormat,
          cipherMode: "ECB",
          padding: trace.meta.padding,
          traceScope: "required",
        });

        const expectedHex =
          inputFormat === "hex"
            ? inputValue.replace(/\s+/g, "").toLowerCase()
            : utf8ToHex(inputValue).toLowerCase();
        const actualHex = res.data.result.outputHex.toLowerCase();
        const verified = expectedHex === actualHex;

        setRoundTrip({
          verified,
          verifiedHex: actualHex,
          message: verified
            ? `Dekripsi balik cocok dengan plaintext awal (${actualHex.slice(0, 12)}…)`
            : "Hasil dekripsi balik tidak cocok dengan input awal.",
        });
      } else {
        const res = await encryptAes128({
          input: trace.result.outputHex,
          inputFormat: "hex",
          key: cleanKey,
          keyFormat,
          cipherMode: "ECB",
          padding: "none",
          traceScope: "required",
        });

        const expectedCipherHex =
          inputFormat === "hex"
            ? inputValue.replace(/\s+/g, "").toLowerCase()
            : Array.from(atob(inputValue.trim()), (c) =>
                c.charCodeAt(0).toString(16).padStart(2, "0")
              )
                .join("")
                .toLowerCase();
        const actualHex = res.data.result.outputHex.toLowerCase();
        const verified = expectedCipherHex === actualHex;

        setRoundTrip({
          verified,
          verifiedHex: actualHex,
          message: verified
            ? `Enkripsi balik cocok dengan ciphertext awal (${actualHex.slice(0, 12)}…)`
            : "Hasil enkripsi balik tidak cocok dengan ciphertext awal.",
        });
      }
    } catch (err) {
      setRoundTrip({
        verified: false,
        message:
          err instanceof AesClientError
            ? err.message
            : "Gagal melakukan uji round-trip.",
      });
    } finally {
      setIsLoading(false);
    }
  };

  const handleFillNist = () => {
    const nextInput =
      mode === "encrypt" ? NIST_VECTOR.plaintextHex : NIST_VECTOR.ciphertextHex;
    setInputFormat("hex");
    setKeyFormat("hex");
    setInputValue(nextInput);
    setKeyValue(NIST_VECTOR.keyHex);
    setInputError(null);
    setKeyError(null);
    setApiError(null);
    setRoundTrip(null);
  };

  const handleReset = () => {
    setInputValue("");
    setKeyValue("");
    setInputError(null);
    setKeyError(null);
    setApiError(null);
    setRoundTrip(null);
  };

  const cleanCurrentInput =
    inputFormat === "hex" ? inputValue.replace(/\s+/g, "").toLowerCase() : "";
  const cleanCurrentKey =
    keyFormat === "hex" ? keyValue.replace(/\s+/g, "").toLowerCase() : "";

  const isNistInput =
    trace !== null &&
    cleanCurrentKey === NIST_VECTOR.keyHex &&
    ((mode === "encrypt" && cleanCurrentInput === NIST_VECTOR.plaintextHex) ||
      (mode === "decrypt" && cleanCurrentInput === NIST_VECTOR.ciphertextHex));

  const nistCheck: NistVerificationStatus | null = isNistInput
    ? {
        expectedHex:
          mode === "encrypt"
            ? NIST_VECTOR.ciphertextHex
            : NIST_VECTOR.plaintextHex,
        matched:
          trace.result.outputHex.toLowerCase() ===
          (mode === "encrypt"
            ? NIST_VECTOR.ciphertextHex
            : NIST_VECTOR.plaintextHex),
      }
    : null;

  return (
    <div className="aes-canvas min-h-screen flex flex-col">
      <TopNavbar dataSource={dataSource} />
      <ToastNotification toast={toast} onClose={() => setToast(null)} />

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 pb-16 sm:px-6 min-w-0">
        <HeroModeSwitcher mode={mode} onModeChange={handleModeChange} />

        {dataSource === "fallback" ? (
          <div className="mb-5 flex items-center gap-2.5 rounded-[14px] border border-[#0071E3]/20 bg-[#0071E3]/[0.06] px-4 py-2.5 text-[12.5px] text-[#1D1D1F]">
            <Info className="h-4 w-4 shrink-0 text-[#0071E3]" aria-hidden="true" />
            <span>
              Endpoint backend{" "}
              <code className="font-mono text-[#0066CC]">
                /api/aes128/{mode}
              </code>{" "}
              belum tersedia di server lokal—menampilkan hasil simulasi NIST
              FIPS-197 lokal agar seluruh trace tetap dapat diuji.
            </span>
          </div>
        ) : null}

        <div className="space-y-6">
          <ControlOutputDeck
            mode={mode}
            inputValue={inputValue}
            inputFormat={inputFormat}
            keyValue={keyValue}
            keyFormat={keyFormat}
            inputError={inputError}
            keyError={keyError}
            apiError={apiError}
            isLoading={isLoading}
            trace={trace}
            roundTrip={roundTrip}
            nistCheck={nistCheck}
            onInputChange={(val) => {
              setInputValue(val);
              if (inputError) setInputError(null);
            }}
            onInputFormatChange={(fmt) => {
              setInputFormat(fmt);
              setInputError(null);
            }}
            onKeyChange={(val) => {
              setKeyValue(val);
              if (keyError) setKeyError(null);
            }}
            onKeyFormatChange={(fmt) => {
              setKeyFormat(fmt);
              setKeyError(null);
            }}
            onSubmit={() =>
              void executeAes(
                mode,
                inputValue,
                inputFormat,
                keyValue,
                keyFormat,
                true
              )
            }
            onRoundTripTest={() => void handleRoundTripTest()}
            onFillNist={handleFillNist}
            onReset={handleReset}
          />

          <RoundNavigator
            mode={mode}
            selectedRound={selectedRound}
            onSelectRound={setSelectedRound}
          />

          {trace ? (
            <ProcessStages
              mode={mode}
              trace={trace}
              selectedRound={selectedRound}
            />
          ) : null}
        </div>
      </main>
    </div>
  );
}
