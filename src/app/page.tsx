"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Info } from "lucide-react";
import {
  AesClientError,
  NIST_VECTOR,
  decryptAes128,
  encryptAes128,
} from "@/lib/api/aesClient";
import type {
  AesTraceResponse,
  CipherMode,
  PaddingScheme,
} from "@/lib/crypto/types";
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
import {
  RoundNavigator,
  type StageSelection,
} from "@/components/aes/RoundNavigator";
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
  const [cipherMode, setCipherMode] = useState<CipherMode>("ECB");
  const [padding, setPadding] = useState<PaddingScheme>("none");
  const [ivValue, setIvValue] = useState<string>("");

  const [selectedStage, setSelectedStage] = useState<StageSelection>(1);
  const [trace, setTrace] = useState<AesTraceResponse | null>(null);
  const [dataSource, setDataSource] = useState<"api" | "fallback" | null>(null);
  const [roundTrip, setRoundTrip] = useState<RoundTripStatus | null>(null);

  const [inputError, setInputError] = useState<string | null>(null);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [ivError, setIvError] = useState<string | null>(null);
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
      kFmt: KeyFormat,
      cMode: CipherMode,
      pad: PaddingScheme,
      iv: string
    ): boolean => {
      let ok = true;
      const trimmedVal = val.trim();
      const trimmedKey = key.trim();
      const trimmedIv = iv.trim();

      if (!trimmedVal) {
        setInputError("Input blok data tidak boleh kosong.");
        ok = false;
      } else if (fmt === "hex") {
        const clean = trimmedVal.replace(/\s+/g, "");
        if (!/^[0-9a-fA-F]+$/.test(clean)) {
          setInputError("Input hex hanya boleh berisi karakter 0-9 dan a-f.");
          ok = false;
        } else if (clean.length % 2 !== 0) {
          setInputError("Input hex harus berjumlah genap (2 karakter per byte).");
          ok = false;
        } else if ((targetMode === "decrypt" || pad === "none") && clean.length % 32 !== 0) {
          setInputError(
            "Input hex harus kelipatan 32 karakter (16 byte / 128-bit per blok)."
          );
          ok = false;
        } else {
          setInputError(null);
        }
      } else if (fmt === "utf8" && targetMode === "encrypt" && pad === "none") {
        const len = new TextEncoder().encode(val).length;
        if (len === 0 || len % 16 !== 0) {
          setInputError(
            `Dengan padding None, teks UTF-8 harus kelipatan 16 byte (saat ini ${len} byte). Aktifkan PKCS#7 untuk panjang bebas.`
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

      if (cMode === "CBC") {
        const cleanIv = trimmedIv.replace(/\s+/g, "");
        if (!cleanIv) {
          if (targetMode === "decrypt") {
            setIvError("Mode CBC dekripsi membutuhkan IV 32 karakter hex (16 byte).");
            ok = false;
          } else {
            setIvError(null);
          }
        } else if (!/^[0-9a-fA-F]{32}$/.test(cleanIv)) {
          setIvError("IV harus tepat 32 karakter hex (16 byte / 128-bit).");
          ok = false;
        } else {
          setIvError(null);
        }
      } else {
        setIvError(null);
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
      cMode: CipherMode,
      pad: PaddingScheme,
      iv: string,
      notify = false
    ) => {
      if (!validateFields(targetMode, val, fmt, key, kFmt, cMode, pad, iv)) {
        if (notify) {
          showToast(
            "error",
            "Input Tidak Valid",
            "Periksa kembali blok data, cipher key, atau parameter IV."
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
        const cleanIv = cMode === "CBC" ? iv.replace(/\s+/g, "") : "";

        const res =
          targetMode === "encrypt"
            ? await encryptAes128(
                {
                  input: cleanInput,
                  inputFormat: fmt as EncryptInputFormat,
                  key: cleanKey,
                  keyFormat: kFmt,
                  cipherMode: cMode,
                  ...(cMode === "CBC" && cleanIv ? { iv: cleanIv } : {}),
                  padding: pad,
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
                  cipherMode: cMode,
                  ...(cMode === "CBC" && cleanIv ? { iv: cleanIv } : {}),
                  padding: pad,
                  traceScope: "all",
                },
                controller.signal
              );

        setTrace(res.data);
        setDataSource(res.source);
        if (cMode === "CBC" && res.data.meta.ivHex) {
          setIvValue(res.data.meta.ivHex);
        }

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
    setIvError(null);
    setApiError(null);
    setRoundTrip(null);

    const nextCipherMode = trace?.meta.cipherMode ?? cipherMode;
    const nextPadding = trace?.meta.padding ?? padding;
    const nextIv = trace?.meta.ivHex ?? ivValue;

    const nextFormat: EncryptInputFormat | DecryptInputFormat = "hex";
    const nextInput =
      nextMode === "decrypt"
        ? trace?.result.outputHex ?? NIST_VECTOR.ciphertextHex
        : trace?.mode === "decrypt"
          ? trace.result.outputHex
          : NIST_VECTOR.plaintextHex;

    setCipherMode(nextCipherMode);
    setPadding(nextPadding);
    setIvValue(nextIv);
    setInputFormat(nextFormat);
    setInputValue(nextInput);
    void executeAes(
      nextMode,
      nextInput,
      nextFormat,
      keyValue,
      keyFormat,
      nextCipherMode,
      nextPadding,
      nextIv
    );
  };

  const handleRoundTripTest = async () => {
    if (!trace) return;
    setIsLoading(true);
    setApiError(null);

    try {
      const cleanKey = keyFormat === "hex" ? keyValue.replace(/\s+/g, "") : keyValue;
      const activeCipherMode = trace.meta.cipherMode;
      const activePadding = trace.meta.padding;
      const activeIv = trace.meta.ivHex;

      if (mode === "encrypt") {
        const res = await decryptAes128({
          input: trace.result.outputHex,
          inputFormat: "hex",
          key: cleanKey,
          keyFormat,
          cipherMode: activeCipherMode,
          ...(activeIv ? { iv: activeIv } : {}),
          padding: activePadding,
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
          cipherMode: activeCipherMode,
          ...(activeIv ? { iv: activeIv } : {}),
          padding: activePadding,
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

  const handleGenerateIv = () => {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
      ""
    );
    setIvValue(hex);
    setIvError(null);
  };

  const handleFillNist = () => {
    const nextInput =
      mode === "encrypt" ? NIST_VECTOR.plaintextHex : NIST_VECTOR.ciphertextHex;
    setInputFormat("hex");
    setKeyFormat("hex");
    setCipherMode("ECB");
    setPadding("none");
    setIvValue("");
    setInputValue(nextInput);
    setKeyValue(NIST_VECTOR.keyHex);
    setInputError(null);
    setKeyError(null);
    setIvError(null);
    setApiError(null);
    setRoundTrip(null);
  };

  const handleReset = () => {
    setInputValue("");
    setKeyValue("");
    setIvValue("");
    setTrace(null);
    setInputError(null);
    setKeyError(null);
    setIvError(null);
    setApiError(null);
    setRoundTrip(null);
  };

  const cleanCurrentInput =
    inputFormat === "hex" ? inputValue.replace(/\s+/g, "").toLowerCase() : "";
  const cleanCurrentKey =
    keyFormat === "hex" ? keyValue.replace(/\s+/g, "").toLowerCase() : "";

  const isNistInput =
    trace !== null &&
    trace.meta.cipherMode === "ECB" &&
    trace.meta.padding === "none" &&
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

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 pb-16 sm:px-6 min-w-0">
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
            cipherMode={cipherMode}
            padding={padding}
            ivValue={ivValue}
            inputError={inputError}
            keyError={keyError}
            ivError={ivError}
            apiError={apiError}
            isLoading={isLoading}
            trace={trace}
            roundTrip={roundTrip}
            nistCheck={nistCheck}
            onInputChange={(val) => {
              setInputValue(val);
              if (inputError) setInputError(null);
              if (!val.trim()) {
                setTrace(null);
                setRoundTrip(null);
              }
            }}
            onInputFormatChange={(fmt) => {
              setInputFormat(fmt);
              setInputError(null);
              if (mode === "encrypt") {
                setPadding(fmt === "utf8" ? "pkcs7" : "none");
              }
            }}
            onKeyChange={(val) => {
              setKeyValue(val);
              if (keyError) setKeyError(null);
            }}
            onKeyFormatChange={(fmt) => {
              setKeyFormat(fmt);
              setKeyError(null);
            }}
            onCipherModeChange={(nextCm) => {
              setCipherMode(nextCm);
              setIvError(null);
            }}
            onPaddingChange={(nextPad) => {
              setPadding(nextPad);
              setInputError(null);
            }}
            onIvChange={(val) => {
              setIvValue(val);
              if (ivError) setIvError(null);
            }}
            onGenerateIv={handleGenerateIv}
            onSubmit={() =>
              void executeAes(
                mode,
                inputValue,
                inputFormat,
                keyValue,
                keyFormat,
                cipherMode,
                padding,
                ivValue,
                true
              )
            }
            onRoundTripTest={() => void handleRoundTripTest()}
            onFillNist={handleFillNist}
            onReset={handleReset}
          />

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-[240px_1fr] items-start">
            <RoundNavigator
              mode={mode}
              selectedStage={selectedStage}
              onSelectStage={setSelectedStage}
            />

            <div className="min-w-0">
              {trace ? (
                <ProcessStages
                  mode={mode}
                  trace={trace}
                  selectedStage={selectedStage}
                />
              ) : null}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
