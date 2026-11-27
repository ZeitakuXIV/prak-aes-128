"use client";

import { Layers } from "lucide-react";
import type { SimulatorMode } from "./HeroModeSwitcher";

interface RoundNavigatorProps {
  mode: SimulatorMode;
  selectedRound: number;
  onSelectRound: (round: number) => void;
}

const MAIN_ROUNDS = [1, 2, 3, 4, 5, 6, 7, 8, 9] as const;

export function RoundNavigator({
  mode,
  selectedRound,
  onSelectRound,
}: RoundNavigatorProps) {
  const isEncrypt = mode === "encrypt";

  return (
    <section
      id="alur-fips"
      className="glass-card px-5 py-4 space-y-3"
      aria-label="Navigator Tahapan dan Ronde FIPS-197"
    >
      {/* Top Row: Stage & Round Pills */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-[#1D1D1F] mr-1">
          <Layers className="h-4 w-4 text-[#0071E3]" aria-hidden="true" />
          <span>{isEncrypt ? "Tahapan FIPS-197:" : "Tahapan InvCipher:"}</span>
        </span>

        <a
          href="#key-expansion"
          className="rounded-full px-3 py-1 text-[12px] font-medium text-[#6E6E73] transition-colors hover:bg-white/80 hover:text-[#1D1D1F]"
        >
          Tahap 0: Key Exp
        </a>

        <a
          href="#initial-round"
          className="rounded-full px-3 py-1 text-[12px] font-medium text-[#6E6E73] transition-colors hover:bg-white/80 hover:text-[#1D1D1F]"
        >
          {isEncrypt ? "Init (K0)" : "Init (K10)"}
        </a>

        {MAIN_ROUNDS.map((roundNum) => {
          const active = selectedRound === roundNum;
          const label = isEncrypt
            ? `Ronde ${roundNum}`
            : `Ronde ${roundNum} (K${10 - roundNum})`;
          return (
            <button
              key={roundNum}
              type="button"
              onClick={() => onSelectRound(roundNum)}
              aria-pressed={active}
              className={`rounded-full px-3.5 py-1 text-[12px] tabular-nums transition-all duration-150 cursor-pointer ${
                active
                  ? "btn-apple-primary font-semibold"
                  : "font-medium text-[#6E6E73] hover:bg-white/80 hover:text-[#1D1D1F]"
              }`}
            >
              {label}
            </button>
          );
        })}

        <a
          href="#final-round"
          className="rounded-full px-3 py-1 text-[12px] font-medium text-[#6E6E73] transition-colors hover:bg-white/80 hover:text-[#1D1D1F]"
        >
          {isEncrypt ? "Ronde 10 (Final)" : "Ronde 10 (K0)"}
        </a>
      </div>

      {/* Bottom Bar: Algorithm Flow Banner */}
      <div className="rounded-[12px] border border-[#0071E3]/15 bg-[#0071E3]/[0.06] px-4 py-2.5 font-mono text-[11.5px] leading-relaxed text-[#1D1D1F] overflow-x-auto">
        <span className="font-bold text-[#0066CC]">
          {isEncrypt ? "ALUR ALGORITMA:" : "ALUR DEKRIPSI:"}
        </span>{" "}
        {isEncrypt
          ? "Key Expansion (K0–K10)  >  AddRoundKey (K0)  >  9× [SubBytes → ShiftRows → MixColumns → AddRoundKey]  >  R10 Final (Tanpa MixColumns)"
          : "Key Expansion (K10→K0)  >  AddRoundKey (K10)  >  9× [InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns]  >  R10 Final (K0)"}
      </div>
    </section>
  );
}
