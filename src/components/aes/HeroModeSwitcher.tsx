"use client";

import { Lock, Unlock } from "lucide-react";

export type SimulatorMode = "encrypt" | "decrypt";

interface HeroModeSwitcherProps {
  mode: SimulatorMode;
  onModeChange: (next: SimulatorMode) => void;
}

export function HeroModeSwitcher({ mode, onModeChange }: HeroModeSwitcherProps) {
  const isEncrypt = mode === "encrypt";

  return (
    <section className="pt-7 pb-6 sm:pt-9 sm:pb-7 flex flex-col items-center text-center">
      <p className="text-[12px] font-semibold uppercase tracking-[0.9px] text-[#0066CC]">
        {isEncrypt
          ? "NIST FIPS-197 · 128-BIT BLOCK CIPHER"
          : "NIST FIPS-197 · INVERSE CIPHER (128-BIT)"}
      </p>

      <h1 className="mt-3 text-4xl sm:text-[52px] font-bold tracking-[-1.3px] leading-[1.08] text-[#1D1D1F]">
        AES-128 Cipher.
      </h1>

      <p className="mt-3 max-w-[680px] text-[15px] sm:text-[18px] leading-[26px] text-[#6E6E73]">
        {isEncrypt
          ? "Simulasi enkripsi dan dekripsi AES-128 dengan visualisasi matriks 4×4 serta perhitungan matematis lengkap di setiap tahap algoritma."
          : "Dekripsi Ciphertext kembali ke Plaintext asli dengan urutan kunci terbalik (K10 → K0) serta perhitungan matematis di setiap tahap InvCipher."}
      </p>

      <div
        role="tablist"
        aria-label="Mode operasi AES-128"
        className="mt-5 inline-flex items-center gap-1.5 rounded-full border border-[#1D1D1F]/[0.08] bg-white/82 p-[5px] backdrop-blur-md shadow-[inset_0_1.5px_2px_rgba(255,255,255,0.95),0_2px_6px_rgba(0,0,0,0.03),0_14px_36px_rgba(0,0,0,0.06)]"
      >
        <button
          type="button"
          role="tab"
          aria-selected={isEncrypt}
          onClick={() => onModeChange("encrypt")}
          className={`inline-flex items-center justify-center gap-2 rounded-full px-5 py-2.5 text-[14px] transition-all duration-150 cursor-pointer ${
            isEncrypt
              ? "btn-apple-primary font-semibold"
              : "font-medium text-[#6E6E73] hover:text-[#1D1D1F]"
          }`}
        >
          <Lock className="h-[15px] w-[15px]" aria-hidden="true" />
          <span>Enkripsi (Encrypt)</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={!isEncrypt}
          onClick={() => onModeChange("decrypt")}
          className={`inline-flex items-center justify-center gap-2 rounded-full px-5 py-2.5 text-[14px] transition-all duration-150 cursor-pointer ${
            !isEncrypt
              ? "btn-apple-primary font-semibold"
              : "font-medium text-[#6E6E73] hover:text-[#1D1D1F]"
          }`}
        >
          <Unlock className="h-[15px] w-[15px]" aria-hidden="true" />
          <span>Dekripsi (Decrypt)</span>
        </button>
      </div>
    </section>
  );
}
