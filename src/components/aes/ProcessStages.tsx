"use client";

import { useState } from "react";
import {
  ArrowDownRight,
  ArrowLeftRight,
  CheckCircle2,
  Grid3x3,
  KeyRound,
  Shuffle,
} from "lucide-react";
import type {
  AesTraceResponse,
  Round,
  RoundKeyEntry,
  Step,
} from "@/lib/crypto/types";
import type { SimulatorMode } from "./HeroModeSwitcher";
import { Matrix4x4Card } from "./Matrix4x4Card";
import type { StageSelection } from "./RoundNavigator";
import { SboxLookupTable } from "./SboxLookupTable";

interface ProcessStagesProps {
  mode: SimulatorMode;
  trace: AesTraceResponse;
  selectedStage: StageSelection;
}

function formatKeyGroups(hex: string): string {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  return clean.match(/.{1,8}/g)?.join(" ") ?? clean;
}

function formatHexBytes(hex: string): string {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  return clean.match(/.{1,2}/g)?.join(" ") ?? clean;
}

function formatHex4(hex: string): string {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  return clean.match(/.{1,4}/g)?.join(" ") ?? clean;
}

const STEP_META: Record<
  Step["operation"],
  { title: string; subtitle: string }
> = {
  SubBytes: {
    title: "SubBytes (Tabel S-Box)",
    subtitle: "Substitusi non-linear tiap byte State melalui tabel AES S-Box.",
  },
  ShiftRows: {
    title: "ShiftRows (Geser Kiri)",
    subtitle:
      "Pergeseran siklik ke kiri: Row 0 tetap, Row 1 (1×), Row 2 (2×), Row 3 (3×).",
  },
  MixColumns: {
    title: "MixColumns GF(2⁸)",
    subtitle:
      "Setiap kolom dikalikan matriks [02 03 01 01] pada Galois Field GF(2⁸).",
  },
  AddRoundKey: {
    title: "AddRoundKey",
    subtitle: "State di-XOR-kan byte-per-byte dengan Round Key aktif.",
  },
  InvShiftRows: {
    title: "InvShiftRows (Geser Kanan)",
    subtitle:
      "Pergeseran siklik ke kanan: Row 0 tetap, Row 1 (1×), Row 2 (2×), Row 3 (3×).",
  },
  InvSubBytes: {
    title: "InvSubBytes (Inv S-Box)",
    subtitle:
      "Setiap byte dipetakan balik menggunakan tabel Inverse S-Box NIST.",
  },
  InvMixColumns: {
    title: "InvMixColumns GF(2⁸)",
    subtitle:
      "Setiap kolom dikalikan matriks invers [0E 0B 0D 09] pada GF(2⁸).",
  },
};

function RoundKeyDerivationPanel({
  roundKey,
  isEncrypt,
}: {
  roundKey: RoundKeyEntry;
  isEncrypt: boolean;
}) {
  const kIdx = roundKey.round;
  const derivation = roundKey.derivation;

  if (!derivation) {
    // K0 (original 128-bit cipher key)
    return (
      <section className="glass-card p-6 space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
              KEY EXPANSION · ROUND KEY K0
            </p>
            <h2 className="mt-1 text-[20px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
              Kunci K0 (Cipher Key Awal 128-bit)
            </h2>
          </div>
          <span className="font-mono text-[12px] font-medium text-[#6E6E73]">
            w[0]–w[3] langsung diambil dari Cipher Key
          </span>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-[200px_1fr] items-center">
          <Matrix4x4Card
            matrix={roundKey.matrix}
            label="Matriks K0"
            variant="accent"
            centeredLabel
          />
          <div className="space-y-2 min-w-0">
            <p className="text-[13px] leading-relaxed text-[#6E6E73]">
              K0 adalah 16 byte Cipher Key awal yang belum mengalami transformasi
              RotWord/SubWord/Rcon. Pada tahap ini, K0 dipakai langsung untuk{" "}
              <span className="font-mono text-[#1D1D1F]">
                AddRoundKey (⊕ K0)
              </span>
              .
            </p>
            <div className="rounded-[12px] border border-[#1D1D1F]/[0.07] bg-white/80 px-3.5 py-2.5 font-mono text-[12.5px] font-semibold text-[#1D1D1F] tabular-nums break-all">
              K0 = {formatKeyGroups(roundKey.keyHex)}
            </div>
          </div>
        </div>
      </section>
    );
  }

  const wStart = derivation.firstWordIndex;
  const s = derivation.firstWordSteps;

  const cards = [
    {
      step: `1. Ambil w[${wStart - 1}]`,
      value: formatHexBytes(s.prevWordHex),
      highlight: false,
    },
    {
      step: `2. RotWord(w[${wStart - 1}])`,
      value: formatHexBytes(s.rotWordHex),
      highlight: false,
    },
    {
      step: `3. SubWord ⊕ Rcon[${kIdx}]`,
      value: `${s.subWordHex.toUpperCase()} ⊕ ${s.rconHex.toUpperCase()} = ${s.xorRconHex.toUpperCase()}`,
      highlight: false,
    },
    {
      step: `4. w[${wStart}] = w[${wStart - 4}] ⊕ SubWord(RotWord(w[${wStart - 1}])) ⊕ Rcon[${kIdx}]`,
      value: `${s.baseWordHex.toUpperCase()} ⊕ ${s.xorRconHex.toUpperCase()} = ${s.resultWordHex.toUpperCase()}`,
      highlight: true,
    },
  ];

  return (
    <section className="glass-card p-6 space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
            KEY EXPANSION · ASAL ROUND KEY K{kIdx}
          </p>
          <h2 className="mt-1 text-[20px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
            Pembentukan Kunci K{kIdx} untuk AddRoundKey
            {isEncrypt ? "" : " (InvCipher)"}
          </h2>
        </div>
      </div>

      {/* 4-Step Derivation for w[4*k] */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card) => (
          <div
            key={card.step}
            className={`rounded-[14px] border p-3.5 min-w-0 ${
              card.highlight
                ? "border-[#0071E3]/30 bg-[#0071E3]/[0.06]"
                : "border-[#1D1D1F]/[0.06] bg-white/75"
            }`}
          >
            <div
              className={`text-[11.5px] font-semibold ${
                card.highlight ? "text-[#0066CC]" : "text-[#6E6E73]"
              }`}
            >
              {card.step}
            </div>
            <div
              className={`mt-1.5 font-mono text-[12px] font-semibold tabular-nums break-words ${
                card.highlight ? "text-[#0066CC]" : "text-[#1D1D1F]"
              }`}
            >
              {card.value}
            </div>
          </div>
        ))}
      </div>

      {/* Remaining 3 Words + Resulting K_r Matrix */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-[1fr_200px] items-center pt-1">
        <div className="space-y-2 min-w-0">
          <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#6E6E73]">
            3 Word Berikutnya (XOR Sederhana)
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            {derivation.otherWords.map((w) => (
              <div
                key={w.wordIndex}
                className="rounded-[12px] border border-[#1D1D1F]/[0.06] bg-[#F5F5F7]/80 p-3 min-w-0"
              >
                <div className="font-mono text-[11px] font-semibold text-[#6E6E73]">
                  w[{w.wordIndex}] = w[{w.baseWordIndex}] ⊕ w[{w.prevWordIndex}]
                </div>
                <div className="mt-1 font-mono text-[11px] text-[#6E6E73] tabular-nums break-all">
                  {w.baseWordHex.toUpperCase()} ⊕ {w.prevWordHex.toUpperCase()}
                </div>
                <div className="mt-0.5 font-mono text-[12px] font-bold text-[#1D1D1F] tabular-nums">
                  = {w.resultWordHex.toUpperCase()}
                </div>
              </div>
            ))}
          </div>
          <div className="rounded-[12px] border border-[#0071E3]/20 bg-[#0071E3]/[0.05] px-3.5 py-2 font-mono text-[12px] font-semibold text-[#0066CC] tabular-nums break-all">
            Hasil K{kIdx} = {formatKeyGroups(roundKey.keyHex)}
          </div>
        </div>

        <Matrix4x4Card
          matrix={roundKey.matrix}
          label={`Matriks K${kIdx}`}
          variant="accent"
          centeredLabel
        />
      </div>
    </section>
  );
}

function RoundStepsGrid({
  round,
  isEncrypt,
  activeRoundKeyIndex,
  isFinal,
}: {
  round: Round;
  isEncrypt: boolean;
  activeRoundKeyIndex: number;
  isFinal: boolean;
}) {
  const stepCount = round.steps.length;

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3 px-1">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
            {isFinal
              ? isEncrypt
                ? "RONDE 10 FINAL"
                : "RONDE 10 DEKRIPSI FINAL"
              : isEncrypt
                ? `RONDE ${round.index} · 4 TRANSFORMASI INTI`
                : `RONDE ${round.index} DEKRIPSI · 4 TRANSFORMASI INVERS`}
          </p>
          <h2 className="mt-1 text-[22px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
            Detail Perhitungan — {round.label.replace(/\s*\(Final\)/i, "")}
            {isEncrypt ? "" : " Dekripsi"} ({stepCount}{" "}
            {isEncrypt ? "Transformasi" : "Transformasi Invers"})
          </h2>
        </div>
        <div className="font-mono text-[12px] font-medium text-[#6E6E73]">
          {isFinal
            ? isEncrypt
              ? `SubBytes → ShiftRows → AddRoundKey(K${activeRoundKeyIndex})`
              : `InvShiftRows → InvSubBytes → AddRoundKey(K${activeRoundKeyIndex})`
            : isEncrypt
              ? `SubBytes → ShiftRows → MixColumns → AddRoundKey(K${activeRoundKeyIndex})`
              : `InvShiftRows → InvSubBytes → AddRoundKey(K${activeRoundKeyIndex}) → InvMixColumns`}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
        {round.steps.map((step, idx) => {
          const info = STEP_META[step.operation];
          const displayTitle =
            step.operation === "AddRoundKey"
              ? `AddRoundKey (⊕ K${activeRoundKeyIndex})`
              : info.title;
          const subtitle =
            step.operation === "AddRoundKey"
              ? isFinal
                ? isEncrypt
                  ? `Hasil ShiftRows di-XOR-kan dengan Round Key K${activeRoundKeyIndex} untuk menghasilkan Ciphertext.`
                  : `Hasil InvSubBytes di-XOR-kan dengan Round Key K${activeRoundKeyIndex} untuk memulihkan Plaintext.`
                : isEncrypt
                  ? `Hasil MixColumns di-XOR-kan dengan Round Key K${activeRoundKeyIndex}.`
                  : `Hasil InvSubBytes di-XOR-kan dengan Round Key K${activeRoundKeyIndex}.`
              : info.subtitle;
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

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-[190px_1fr] items-start">
                <Matrix4x4Card matrix={step.after} variant="accent" />

                <div className="space-y-3 min-w-0">
                  <p className="text-[12.5px] leading-relaxed text-[#6E6E73]">
                    {subtitle}
                  </p>

                  {step.calculations?.length ? (
                    <div className="rounded-[12px] border border-[#1D1D1F]/[0.06] bg-[#F5F5F7]/85 p-3">
                      <div className="text-[10px] font-bold uppercase tracking-[0.7px] text-[#0066CC]">
                        PERHITUNGAN BYTE
                      </div>
                      <div className="mt-1.5 max-h-[112px] overflow-y-auto pr-1 font-mono text-[11.5px] leading-relaxed text-[#1D1D1F] tabular-nums break-words space-y-0.5">
                        {step.calculations.map((calc, cIdx) => (
                          <div key={cIdx}>{calc}</div>
                        ))}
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
  );
}

export function ProcessStages({
  mode,
  trace,
  selectedStage,
}: ProcessStagesProps) {
  const isEncrypt = mode === "encrypt";
  const [selectedKeyRound, setSelectedKeyRound] = useState<number>(1);

  const orderedRoundKeys = isEncrypt
    ? trace.keyExpansion.roundKeys
    : [...trace.keyExpansion.roundKeys].reverse();

  const initialRound: Round | undefined = trace.rounds.find(
    (r) => r.type === "initial" || r.index === 0
  );

  // Full Key Expansion View
  if (selectedStage === "key-expansion") {
    const activeKeyEntry =
      trace.keyExpansion.roundKeys.find(
        (rk) => rk.round === selectedKeyRound
      ) ?? trace.keyExpansion.roundKeys[1];
    const activeDerivation = activeKeyEntry?.derivation;

    const kIdx = activeKeyEntry?.round ?? 1;
    const wStart = activeDerivation?.firstWordIndex ?? 4;
    const activeSteps = activeDerivation?.firstWordSteps;

    const derivationCards = activeSteps
      ? [
          {
            step: `1. Ambil w[${wStart - 1}]`,
            value: formatHexBytes(activeSteps.prevWordHex),
            highlight: false,
          },
          {
            step: `2. RotWord(w[${wStart - 1}])`,
            value: formatHexBytes(activeSteps.rotWordHex),
            highlight: false,
          },
          {
            step: `3. SubWord ⊕ Rcon[${kIdx}]`,
            value: `${activeSteps.subWordHex.toUpperCase()} ⊕ ${activeSteps.rconHex.toUpperCase()} = ${activeSteps.xorRconHex.toUpperCase()}`,
            highlight: false,
          },
          {
            step: `4. w[${wStart}] = w[${wStart - 4}] ⊕ SubWord(RotWord(w[${wStart - 1}])) ⊕ Rcon[${kIdx}]`,
            value: `${activeSteps.baseWordHex.toUpperCase()} ⊕ ${activeSteps.xorRconHex.toUpperCase()} = ${activeSteps.resultWordHex.toUpperCase()}`,
            highlight: true,
          },
        ]
      : null;

    const k0Words =
      !activeDerivation && activeKeyEntry
        ? [0, 1, 2, 3].map((i) => ({
            step: `w[${i}] (Byte ${i * 4}–${i * 4 + 3})`,
            value: formatHexBytes(activeKeyEntry.keyHex.slice(i * 8, i * 8 + 8)),
          }))
        : null;

    return (
      <div className="space-y-6">
        <section id="key-expansion" className="glass-card p-6 space-y-5">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
                Key Expansion · K{kIdx}
              </p>
              <h2 className="mt-1 text-[22px] font-bold tracking-[-0.02em] text-[#1D1D1F]">
                {isEncrypt
                  ? "Ekspansi Kunci (K0 – K10)"
                  : "Ekspansi Kunci & Pembalikan Urutan (K10 – K0)"}
              </h2>
            </div>
            {!activeDerivation ? (
              <span className="font-mono text-[12px] font-medium text-[#6E6E73]">
                K0 = w[0] w[1] w[2] w[3] (Cipher Key 128-bit Awal)
              </span>
            ) : null}
          </div>

          {derivationCards && activeSteps && activeDerivation ? (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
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

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {activeDerivation.otherWords.map((w) => (
                  <div
                    key={w.wordIndex}
                    className="rounded-[12px] border border-[#1D1D1F]/[0.06] bg-[#F5F5F7]/80 p-3 min-w-0"
                  >
                    <div className="font-mono text-[11px] font-semibold text-[#6E6E73]">
                      w[{w.wordIndex}] = w[{w.baseWordIndex}] ⊕ w[
                      {w.prevWordIndex}]
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-[#6E6E73] tabular-nums break-all">
                      {w.baseWordHex.toUpperCase()} ⊕{" "}
                      {w.prevWordHex.toUpperCase()}
                    </div>
                    <div className="mt-0.5 font-mono text-[12px] font-bold text-[#1D1D1F] tabular-nums">
                      = {w.resultWordHex.toUpperCase()}
                    </div>
                  </div>
                ))}
              </div>

              {/* Highlighted AES S-Box Lookup for SubWord of selected K_i */}
              <SboxLookupTable
                rotWordHex={activeSteps.rotWordHex}
                subWordHex={activeSteps.subWordHex}
                wordLabel={`w[${wStart}] · K${kIdx}`}
              />
            </>
          ) : k0Words ? (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
                {k0Words.map((card) => (
                  <div
                    key={card.step}
                    className="rounded-[14px] border border-[#0071E3]/25 bg-[#0071E3]/[0.05] p-3.5 min-w-0"
                  >
                    <div className="text-[12px] font-semibold text-[#0066CC]">
                      {card.step}
                    </div>
                    <div className="mt-1.5 font-mono text-[12.5px] font-semibold text-[#1D1D1F] tabular-nums">
                      {card.value}
                    </div>
                  </div>
                ))}
              </div>
              <div className="rounded-[12px] border border-[#1D1D1F]/[0.07] bg-[#F5F5F7]/80 px-4 py-3 text-[12.5px] leading-relaxed text-[#6E6E73]">
                <span className="font-semibold text-[#1D1D1F]">K0</span> adalah
                16 byte Cipher Key awal yang langsung dibagi menjadi{" "}
                <span className="font-mono text-[#1D1D1F]">w[0]–w[3]</span>{" "}
                tanpa transformasi{" "}
                <span className="font-mono text-[#1D1D1F]">RotWord</span>,{" "}
                <span className="font-mono text-[#1D1D1F]">
                  SubWord (S-Box)
                </span>
                , maupun <span className="font-mono text-[#1D1D1F]">Rcon</span>.
                Pilih <span className="font-semibold text-[#0066CC]">K1–K10</span>{" "}
                di bawah untuk melihat proses S-Box dan Rcon tiap ronde.
              </div>
            </div>
          ) : null}

          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#6E6E73]">
              Pilih Round Key untuk Melihat Rincian
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
              {orderedRoundKeys.map((rk) => {
                const isSelected = selectedKeyRound === rk.round;
                return (
                  <button
                    key={rk.round}
                    type="button"
                    onClick={() => setSelectedKeyRound(rk.round)}
                    aria-pressed={isSelected}
                    className={`text-left rounded-[14px] border px-3.5 py-3 transition-colors cursor-pointer min-w-0 ${
                      isSelected
                        ? "border-[#0071E3]/45 bg-[#0071E3]/[0.07] shadow-[0_2px_10px_rgba(0,113,227,0.10)]"
                        : "border-[#1D1D1F]/[0.07] bg-white/75 hover:bg-white"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-semibold text-[#0066CC]">
                        K{rk.round} ({rk.label.replace(/^K\d+\s*/, "")})
                      </span>
                      {isSelected ? (
                        <span className="rounded-full bg-[#0071E3] px-2 py-0.5 text-[10px] font-semibold text-white">
                          Aktif
                        </span>
                      ) : null}
                    </div>
                    <div className="mt-1 font-mono text-[12.5px] font-medium text-[#1D1D1F] tabular-nums break-all">
                      {formatKeyGroups(rk.keyHex)}
                    </div>
                    {isSelected ? (
                      <div className="mt-3 pt-2.5 border-t border-[#1D1D1F]/[0.07]">
                        <Matrix4x4Card matrix={rk.matrix} variant="compact" />
                      </div>
                    ) : null}
                  </button>
                );
              })}
            </div>
          </div>

          {trace.keyExpansion.rconTable?.length ? (
            <div className="overflow-x-auto rounded-[14px] border border-[#1D1D1F]/[0.07]">
              <table className="w-full text-left text-[12px] text-[#1D1D1F]">
                <caption className="bg-white/75 px-3 py-2.5 text-left font-semibold">
                  Konstanta ronde Rcon
                </caption>
                <thead className="bg-[#F5F5F7] text-[#6E6E73]">
                  <tr>
                    <th scope="col" className="px-3 py-2">Ronde</th>
                    <th scope="col" className="px-3 py-2">Byte</th>
                    <th scope="col" className="px-3 py-2">Word</th>
                    <th scope="col" className="px-3 py-2">Perhitungan</th>
                  </tr>
                </thead>
                <tbody className="font-mono tabular-nums">
                  {trace.keyExpansion.rconTable.map((entry) => {
                    const isActive = entry.round === kIdx;
                    return (
                      <tr
                        key={entry.round}
                        aria-current={isActive ? "true" : undefined}
                        className={isActive ? "bg-[#0071E3]/[0.08] font-semibold text-[#0066CC]" : "bg-white/75"}
                      >
                        <th scope="row" className="px-3 py-2">K{entry.round}</th>
                        <td className="px-3 py-2">{entry.rcByteHex.toUpperCase()}</td>
                        <td className="px-3 py-2">{entry.wordHex.toUpperCase()}</td>
                        <td className="whitespace-nowrap px-3 py-2">{entry.formula}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>

        <Footer />
      </div>
    );
  }

  // Inisiasi / Round 0 / K0 (or K10 for decrypt)
  if (selectedStage === 0) {
    return (
      <div className="space-y-6">
        {initialRound && initialRound.steps[0] ? (
          <section id="initial-round" className="glass-card p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-[0.1em] text-[#0066CC]">
                  {isEncrypt
                    ? "INISIASI · ROUND 0 · K0"
                    : "INISIASI DEKRIPSI · ROUND 0 · K10"}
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
                  label={
                    isEncrypt
                      ? "Plaintext (Column-Major)"
                      : "Ciphertext (Input)"
                  }
                  centeredLabel
                />
              </div>

              <div className="flex items-center justify-center font-mono text-xl font-semibold text-[#0066CC]">
                ⊕
              </div>

              <div className="rounded-[16px] border border-[#1D1D1F]/[0.06] bg-white/65 p-4">
                <Matrix4x4Card
                  matrix={
                    initialRound.steps[0].roundKey ??
                    initialRound.roundKeyMatrix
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
          </section>
        ) : null}

        <Footer />
      </div>
    );
  }

  // Rounds 1–10 (selectedStage is 1..10)
  const activeRound: Round | undefined = trace.rounds.find(
    (r) => r.index === selectedStage
  );
  const activeRoundKeyIndex = isEncrypt ? selectedStage : 10 - selectedStage;
  const activeRoundKeyEntry = trace.keyExpansion.roundKeys.find(
    (rk) => rk.round === activeRoundKeyIndex
  );
  const prevRoundKeyIndex = isEncrypt
    ? selectedStage - 1
    : 10 - (selectedStage - 1);
  const isFinal = selectedStage === 10;

  const inputStateMatrix = activeRound?.steps[0]?.before;
  const finalOutputMatrix =
    activeRound?.steps[activeRound.steps.length - 1]?.after ??
    activeRound?.roundKeyMatrix;

  const inputSourceLabel =
    selectedStage === 1
      ? isEncrypt
        ? "Hasil AddRoundKey Awal (Inisiasi / Round 0 / K0)"
        : "Hasil AddRoundKey Awal (Inisiasi / Round 0 / K10)"
      : isEncrypt
        ? `Hasil Ronde ${selectedStage - 1} (AddRoundKey K${prevRoundKeyIndex})`
        : `Hasil Ronde ${selectedStage - 1} (InvMixColumns / K${prevRoundKeyIndex})`;

  const firstStepName = isEncrypt ? "SubBytes (S-Box)" : "InvShiftRows";

  return (
    <div className="space-y-6">
      {/* 1. Key Expansion for this Round's Key */}
      {activeRoundKeyEntry ? (
        <RoundKeyDerivationPanel
          roundKey={activeRoundKeyEntry}
          isEncrypt={isEncrypt}
        />
      ) : null}

      {/* 2. Input State from Previous Round */}
      {inputStateMatrix ? (
        <section className="glass-card p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] bg-[#0071E3]/10 text-[#0066CC]">
                <ArrowDownRight className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <p className="text-[10.5px] font-semibold uppercase tracking-[0.09em] text-[#0066CC]">
                  STATE MASUK RONDE {selectedStage}
                </p>
                <h3 className="text-[15.5px] font-bold text-[#1D1D1F]">
                  {inputSourceLabel}
                </h3>
              </div>
            </div>
            <span className="rounded-full border border-[#1D1D1F]/[0.08] bg-white/75 px-3 py-1 font-mono text-[11px] font-medium text-[#6E6E73]">
              Input → {firstStepName}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-[200px_1fr] items-center">
            <Matrix4x4Card
              matrix={inputStateMatrix}
              label={`State Input R${selectedStage}`}
              centeredLabel
            />
            <p className="text-[13px] leading-relaxed text-[#6E6E73]">
              Matriks State 4×4 ini adalah output akhir dari{" "}
              <span className="font-semibold text-[#1D1D1F]">
                {selectedStage === 1
                  ? isEncrypt
                    ? "Tahap Inisiasi (Round 0 / AddRoundKey K0)"
                    : "Tahap Inisiasi (Round 0 / AddRoundKey K10)"
                  : `Ronde ${selectedStage - 1} (K${prevRoundKeyIndex})`}
              </span>
              . Setiap byte pada matriks ini langsung masuk ke langkah pertama
              Ronde {selectedStage} ({firstStepName}), sehingga asal setiap byte
              perhitungan dapat ditelusuri dengan jelas.
            </p>
          </div>
        </section>
      ) : null}

      {/* 3. Step-by-Step Calculation Cards (R1–R9: 4 cards, R10: 3 cards without MixColumns) */}
      {activeRound ? (
        <RoundStepsGrid
          round={activeRound}
          isEncrypt={isEncrypt}
          activeRoundKeyIndex={activeRoundKeyIndex}
          isFinal={isFinal}
        />
      ) : null}

      {/* 4. Final Output Box (only on Round 10) */}
      {isFinal && finalOutputMatrix ? (
        <section
          id="final-output"
          className="dark-pro-card p-6 text-white grid grid-cols-1 gap-6 md:grid-cols-[1fr_220px] items-center"
        >
          <div className="space-y-3 min-w-0">
            <div className="inline-flex items-center gap-1.5 rounded-full border border-[#2997FF]/30 bg-[#2997FF]/12 px-3 py-1 font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#2997FF]">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {isEncrypt
                  ? "HASIL AKHIR ENKRIPSI · CIPHERTEXT"
                  : "HASIL AKHIR DEKRIPSI · PLAINTEXT PULIH"}
              </span>
            </div>

            <h3 className="text-[20px] font-bold tracking-[-0.02em] text-white">
              {isEncrypt ? "Ciphertext Final" : "Plaintext Terpulihkan"}
            </h3>

            <div className="rounded-[12px] border border-white/12 bg-black/35 px-4 py-3 font-mono text-[17px] sm:text-[19px] font-semibold tracking-[0.4px] text-white tabular-nums break-words">
              {formatHex4(trace.result.firstBlockHex)}
            </div>

            {trace.meta.blockCount > 1 ? (
              <div className="text-[12px] text-[#A1A1A6]">
                Output lengkap ({trace.meta.blockCount} blok):{" "}
                <span className="font-mono text-white/90 break-all">
                  {formatHex4(trace.result.outputHex)}
                </span>
              </div>
            ) : null}

            {!isEncrypt && trace.result.outputUtf8 ? (
              <div className="text-[12.5px] text-[#A1A1A6]">
                UTF-8:{" "}
                <span className="font-mono text-white/95 break-all">
                  {trace.result.outputUtf8}
                </span>
              </div>
            ) : null}
          </div>

          <div className="w-full max-w-[220px] mx-auto md:mx-0">
            <Matrix4x4Card
              matrix={finalOutputMatrix}
              label={
                isEncrypt
                  ? "Matriks Ciphertext (R10)"
                  : "Matriks Plaintext (R10)"
              }
              variant="dark"
              centeredLabel
            />
          </div>
        </section>
      ) : null}

      <Footer />
    </div>
  );
}

function Footer() {
  return (
    <footer className="flex flex-col gap-4 pt-2 pb-4 text-[11.5px] text-[#6E6E73] sm:flex-row sm:items-start sm:justify-between">
      <span className="font-semibold text-[#1D1D1F]">Praktikum Kriptografi</span>
      <ul className="space-y-1 sm:text-right">
        <li>Aulia Fadhila Mumtaza · 140810240005</li>
        <li>Ibnaty Farah Rabbany · 140810240022</li>
        <li>M. Nurrizal Zid Maulana · 140810240054</li>
      </ul>
    </footer>
  );
}
