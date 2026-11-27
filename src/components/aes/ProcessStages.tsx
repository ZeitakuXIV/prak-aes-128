"use client";

import { useState } from "react";
import { ArrowLeftRight, Grid3x3, KeyRound, Shuffle, Terminal } from "lucide-react";
import type { AesTraceResponse, Round, Step } from "@/lib/crypto/types";
import type { SimulatorMode } from "./HeroModeSwitcher";
import { Matrix4x4Card } from "./Matrix4x4Card";

interface ProcessStagesProps {
  mode: SimulatorMode;
  trace: AesTraceResponse;
  selectedRound: number;
}

function formatKeyGroups(hex: string): string {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  return clean.match(/.{1,8}/g)?.join(" ") ?? clean;
}

const STEP_META: Record<
  Step["operation"],
  { title: string; subtitle: string; badge: string }
> = {
  SubBytes: {
    title: "SubBytes (Tabel S-Box)",
    subtitle: "Substitusi non-linear tiap byte State melalui tabel AES S-Box.",
    badge: "01",
  },
  ShiftRows: {
    title: "ShiftRows (Geser Kiri)",
    subtitle: "Pergeseran siklik ke kiri: Row 0 tetap, Row 1 (1×), Row 2 (2×), Row 3 (3×).",
    badge: "02",
  },
  MixColumns: {
    title: "MixColumns GF(2⁸)",
    subtitle: "Setiap kolom dikalikan matriks [02 03 01 01] pada Galois Field GF(2⁸).",
    badge: "03",
  },
  AddRoundKey: {
    title: "AddRoundKey",
    subtitle: "Hasil MixColumns di-XOR-kan dengan Round Key aktif.",
    badge: "04",
  },
  InvShiftRows: {
    title: "InvShiftRows (Geser Kanan)",
    subtitle: "Pergeseran siklik ke kanan: Row 0 tetap, Row 1 (1×), Row 2 (2×), Row 3 (3×).",
    badge: "01",
  },
  InvSubBytes: {
    title: "InvSubBytes (Inv S-Box)",
    subtitle: "Setiap byte dipetakan balik menggunakan tabel Inverse S-Box NIST.",
    badge: "02",
  },
  InvMixColumns: {
    title: "InvMixColumns GF(2⁸)",
    subtitle: "Setiap kolom dikalikan matriks invers [0E 0B 0D 09] pada GF(2⁸).",
    badge: "04",
  },
};

export function ProcessStages({
  mode,
  trace,
  selectedRound,
}: ProcessStagesProps) {
  const isEncrypt = mode === "encrypt";
  const [expandedKeyRound, setExpandedKeyRound] = useState<number | null>(null);

  const orderedRoundKeys = isEncrypt
    ? trace.keyExpansion.roundKeys
    : [...trace.keyExpansion.roundKeys].reverse();

  const initialRound: Round | undefined = trace.rounds.find(
    (r) => r.type === "initial" || r.index === 0
  );
  const activeMainRound: Round | undefined = trace.rounds.find(
    (r) => r.index === selectedRound
  );
  const finalRound: Round | undefined = trace.rounds.find(
    (r) => r.type === "final" || r.index === 10
  );

  const { sampleSteps, sampleWordIndex } = trace.keyExpansion;

  const derivationCards = [
    {
      step: `1. Ambil w[${sampleWordIndex - 1}]`,
      value: formatKeyGroups(sampleSteps.prevWordHex).split("").join("")
        ? sampleSteps.prevWordHex.toUpperCase().match(/.{1,2}/g)?.join(" ") ?? sampleSteps.prevWordHex
        : sampleSteps.prevWordHex,
      highlight: false,
    },
    {
      step: `2. RotWord(w[${sampleWordIndex - 1}])`,
      value:
        sampleSteps.rotWordHex.toUpperCase().match(/.{1,2}/g)?.join(" ") ??
        sampleSteps.rotWordHex,
      highlight: false,
    },
    {
      step: "3. SubWord ⊕ Rcon[1]",
      value: `${sampleSteps.subWordHex.toUpperCase()} ⊕ ${sampleSteps.rconHex.toUpperCase()} = ${sampleSteps.xorRconHex.toUpperCase()}`,
      highlight: false,
    },
    {
      step: `4. w[${sampleWordIndex}] = w[0] ⊕ temp`,
      value: `${sampleSteps.baseWordHex.toUpperCase()} ⊕ ${sampleSteps.xorRconHex.toUpperCase()} = ${sampleSteps.resultWordHex.toUpperCase()}`,
      highlight: true,
    },
  ];

  const activeRoundKeyIndex = isEncrypt ? selectedRound : 10 - selectedRound;

  return (
    <div className="space-y-6">
      {/* Tahap 0: Key Expansion */}
      <section id="key-expansion" className="glass-card p-6 space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
              {isEncrypt
                ? "TAHAP 0 · KEY EXPANSION (ALGORITHM 2)"
                : "TAHAP 0 · INVERSE KEY SCHEDULE (K10 → K0)"}
            </p>
            <h2 className="mt-1 text-[22px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
              {isEncrypt
                ? "Ekspansi Kunci (K0 – K10)"
                : "Ekspansi Kunci & Pembalikan Urutan (K10 – K0)"}
            </h2>
          </div>
          <span className="font-mono text-[12px] font-medium text-[#6E6E73]">
            w[4] = w[0] ⊕ SubWord(RotWord(w[3])) ⊕ Rcon[1]
          </span>
        </div>

        {/* 4 Derivation Cards for w[4] */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {derivationCards.map((card) => (
            <div
              key={card.step}
              className={`rounded-[14px] border p-3.5 min-w-0 ${
                card.highlight
                  ? "border-[#0071E3]/30 bg-[#0071E3]/[0.06]"
                  : "border-[#1D1D1F]/[0.06] bg-white/75"
              }`}
            >
              <div
                className={`text-[12px] font-semibold ${
                  card.highlight ? "text-[#0066CC]" : "text-[#6E6E73]"
                }`}
              >
                {card.step}
              </div>
              <div
                className={`mt-1.5 font-mono text-[12.5px] font-semibold tabular-nums break-words ${
                  card.highlight ? "text-[#0066CC]" : "text-[#1D1D1F]"
                }`}
              >
                {card.value}
              </div>
            </div>
          ))}
        </div>

        {/* 11 Round Keys Grid */}
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {orderedRoundKeys.map((rk) => {
            const isOpen = expandedKeyRound === rk.round;
            return (
              <button
                key={rk.round}
                type="button"
                onClick={() => setExpandedKeyRound(isOpen ? null : rk.round)}
                className={`text-left rounded-[14px] border px-3.5 py-3 transition-colors cursor-pointer min-w-0 ${
                  isOpen
                    ? "border-[#0071E3]/35 bg-[#0071E3]/[0.05]"
                    : "border-[#1D1D1F]/[0.07] bg-white/75 hover:bg-white"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] font-semibold text-[#0066CC]">
                    K{rk.round} ({rk.label.replace(/^K\d+\s*/, "")})
                  </span>
                </div>
                <div className="mt-1 font-mono text-[12.5px] font-medium text-[#1D1D1F] tabular-nums break-all">
                  {formatKeyGroups(rk.keyHex)}
                </div>
                {isOpen ? (
                  <div className="mt-3 pt-2.5 border-t border-[#1D1D1F]/[0.07]">
                    <Matrix4x4Card matrix={rk.matrix} variant="compact" />
                  </div>
                ) : null}
              </button>
            );
          })}
        </div>
      </section>

      {/* Tahap 1: Initial Round */}
      {initialRound && initialRound.steps[0] ? (
        <section id="initial-round" className="glass-card p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
                {isEncrypt
                  ? "TAHAP 1 · INITIAL ROUND (ROUND 0)"
                  : "TAHAP 1 · INITIAL ROUND DEKRIPSI (ROUND 0)"}
              </p>
              <h2 className="mt-1 text-[22px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
                AddRoundKey Awal (
                {isEncrypt ? "Plaintext ⊕ K0" : "Ciphertext ⊕ K10"})
              </h2>
            </div>
            <span className="rounded-full border border-[#0071E3]/20 bg-[#0071E3]/[0.08] px-3.5 py-1 font-mono text-[12px] font-semibold text-[#0066CC] tabular-nums">
              State₀ = {isEncrypt ? "Plaintext ⊕ K0" : "Ciphertext ⊕ K10"}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-[1fr_auto_1fr_auto_1fr] md:items-center">
            <div className="rounded-[16px] border border-[#1D1D1F]/[0.06] bg-white/65 p-4">
              <Matrix4x4Card
                matrix={initialRound.steps[0].before}
                label={isEncrypt ? "Plaintext (Column-Major)" : "Ciphertext (Input)"}
                centeredLabel
              />
            </div>

            <div className="flex items-center justify-center font-mono text-xl font-semibold text-[#0066CC]">
              ⊕
            </div>

            <div className="rounded-[16px] border border-[#1D1D1F]/[0.06] bg-white/65 p-4">
              <Matrix4x4Card
                matrix={
                  initialRound.steps[0].roundKey ?? initialRound.roundKeyMatrix
                }
                label={isEncrypt ? "Round Key K0" : "Round Key K10"}
                centeredLabel
              />
            </div>

            <div className="flex items-center justify-center font-mono text-xl font-semibold text-[#6E6E73]">
              =
            </div>

            <div className="rounded-[16px] border border-[#0071E3]/20 bg-[#0071E3]/[0.04] p-4">
              <Matrix4x4Card
                matrix={initialRound.steps[0].after}
                label={isEncrypt ? "State Awal R0" : "State Awal Dekripsi"}
                variant="accent"
                centeredLabel
              />
            </div>
          </div>

          {initialRound.steps[0].calculations?.length ? (
            <div className="flex items-center gap-2 rounded-[12px] border border-[#1D1D1F]/[0.07] bg-white/80 px-4 py-2.5 overflow-x-auto">
              <Terminal
                className="h-3.5 w-3.5 shrink-0 text-[#6E6E73]"
                aria-hidden="true"
              />
              <span className="font-mono text-[12px] text-[#1D1D1F] tabular-nums whitespace-nowrap">
                {initialRound.steps[0].calculations.join("  ·  ")}
              </span>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Tahap 2: Ronde Utama 1-9 (Bento Grid 2x2) */}
      {activeMainRound ? (
        <section className="space-y-4">
          <div className="flex flex-wrap items-end justify-between gap-3 px-1">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
                {isEncrypt
                  ? "TAHAP 2 · RONDE UTAMA 1–9"
                  : "TAHAP 2 · RONDE INVERS 1–9"}
              </p>
              <h2 className="mt-1 text-[24px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
                Detail Perhitungan — {activeMainRound.label}
                {isEncrypt ? "" : " Dekripsi"} (4{" "}
                {isEncrypt ? "Transformasi Inti" : "Transformasi Invers"})
              </h2>
            </div>
            <div className="font-mono text-[12px] font-medium text-[#6E6E73]">
              {isEncrypt
                ? `SubBytes → ShiftRows → MixColumns → AddRoundKey(K${activeRoundKeyIndex})`
                : `InvShiftRows → InvSubBytes → AddRoundKey(K${activeRoundKeyIndex}) → InvMixColumns`}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            {activeMainRound.steps.map((step, idx) => {
              const info = STEP_META[step.operation];
              const displayTitle =
                step.operation === "AddRoundKey"
                  ? `AddRoundKey (⊕ K${activeRoundKeyIndex})`
                  : info.title;
              const stepNumber = String(idx + 1).padStart(2, "0");

              const StepIcon =
                step.operation === "SubBytes" || step.operation === "InvSubBytes"
                  ? Grid3x3
                  : step.operation === "ShiftRows" ||
                      step.operation === "InvShiftRows"
                    ? ArrowLeftRight
                    : step.operation === "MixColumns" ||
                        step.operation === "InvMixColumns"
                      ? Shuffle
                      : KeyRound;

              return (
                <article
                  key={step.id}
                  className="glass-card p-5 flex flex-col gap-4 min-w-0"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] bg-[#0071E3]/10 text-[#0066CC]">
                        <StepIcon className="h-4 w-4" aria-hidden="true" />
                      </span>
                      <h3 className="text-[16px] font-bold text-[#1D1D1F] truncate">
                        {displayTitle}
                      </h3>
                    </div>
                    <span className="font-mono text-[12px] font-semibold text-[#0066CC] tabular-nums">
                      {stepNumber}
                    </span>
                  </div>

                  {/* Side-by-side Matrix + Explanation/Calculation */}
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-[200px_1fr] items-start">
                    <Matrix4x4Card matrix={step.after} variant="accent" />

                    <div className="space-y-3 min-w-0">
                      <p className="text-[12.5px] leading-relaxed text-[#6E6E73]">
                        {info.subtitle}
                      </p>

                      {step.calculations?.length ? (
                        <div className="rounded-[12px] border border-[#1D1D1F]/[0.06] bg-[#F5F5F7]/85 p-3">
                          <div className="text-[10px] font-bold uppercase tracking-[0.7px] text-[#0066CC]">
                            PERHITUNGAN BYTE
                          </div>
                          <div className="mt-1.5 font-mono text-[11.5px] leading-relaxed text-[#1D1D1F] tabular-nums break-words">
                            {step.calculations.join(" · ")}
                          </div>
                        </div>
                      ) : null}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        </section>
      ) : null}

      {/* Tahap 3: Ronde 10 Final */}
      {finalRound ? (
        <section
          id="final-round"
          className="glass-card p-6 grid grid-cols-1 gap-6 lg:grid-cols-12 items-center"
        >
          <div className="lg:col-span-8 space-y-2.5 min-w-0">
            <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
              {isEncrypt
                ? "TAHAP 3 · RONDE 10 FINAL (TANPA MIXCOLUMNS)"
                : "TAHAP 3 · RONDE 10 DEKRIPSI FINAL (TANPA INVMIXCOLUMNS)"}
            </p>
            <h2 className="text-[20px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
              {isEncrypt
                ? "SubBytes → ShiftRows → AddRoundKey(K10)"
                : "InvShiftRows → InvSubBytes → AddRoundKey(K0)"}
            </h2>
            <p className="text-[13.5px] leading-relaxed text-[#6E6E73]">
              {isEncrypt
                ? "Setelah Ronde 2–9 selesai, Ronde 10 menutup tanpa MixColumns untuk menghasilkan Ciphertext final yang dapat didekripsi kembali lewat InvCipher (K10 → K0)."
                : "Setelah Ronde 2–9 selesai, Ronde 10 menutup tanpa InvMixColumns menggunakan K0 untuk memulihkan Plaintext asli 100%."}
            </p>
            <div className="pt-1 space-y-1 font-mono text-[12.5px] tabular-nums">
              <div className="text-[#6E6E73] break-all">
                {isEncrypt ? "K10" : "K0"} = {formatKeyGroups(finalRound.roundKeyHex)}
              </div>
              <div className="font-semibold text-[#0066CC] break-all">
                {isEncrypt ? "Ciphertext" : "Plaintext Pulih"} ={" "}
                {formatKeyGroups(trace.result.firstBlockHex)}
              </div>
            </div>
          </div>

          <div className="lg:col-span-4 flex flex-col items-center lg:items-end">
            <div className="w-full max-w-[230px]">
              <Matrix4x4Card
                matrix={
                  finalRound.steps[finalRound.steps.length - 1]?.after ??
                  finalRound.roundKeyMatrix
                }
                label={
                  isEncrypt
                    ? "Ciphertext Final (R10)"
                    : "Plaintext Terpulihkan (R10)"
                }
                variant="accent"
                centeredLabel
              />
            </div>
          </div>
        </section>
      ) : null}

      {/* Footer */}
      <footer className="pt-2 pb-4 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[#6E6E73]">
        <span>
          AESLab · Praktikum Kriptografi · NIST FIPS-197 AES-128 (Nb=4, Nk=4, Nr=10)
        </span>
        <span>
          {isEncrypt
            ? "Apple REA Palette · Liquid Glass · Key Exp → R0 → R1–R9 → R10"
            : "Mode Dekripsi (InvCipher) · Key Exp → K10 → R1–R9 → K0"}
        </span>
      </footer>
    </div>
  );
}
