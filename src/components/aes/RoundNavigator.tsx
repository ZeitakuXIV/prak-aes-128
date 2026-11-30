"use client";

import { KeyRound, Layers, Play, Flag } from "lucide-react";
import type { SimulatorMode } from "./HeroModeSwitcher";

export type StageSelection =
  | "key-expansion"
  | 0
  | 1
  | 2
  | 3
  | 4
  | 5
  | 6
  | 7
  | 8
  | 9
  | 10;

interface RoundNavigatorProps {
  mode: SimulatorMode;
  selectedStage: StageSelection;
  onSelectStage: (stage: StageSelection) => void;
}

const MAIN_ROUNDS = [1, 2, 3, 4, 5, 6, 7, 8, 9] as const;

export function RoundNavigator({
  mode,
  selectedStage,
  onSelectStage,
}: RoundNavigatorProps) {
  const isEncrypt = mode === "encrypt";

  return (
    <aside
      id="alur-fips"
      className="glass-card p-4 lg:sticky lg:top-20"
      aria-label="Sidebar Tahapan dan Ronde FIPS-197"
    >
      <div className="flex items-center gap-2 px-2 pb-3 mb-2 border-b border-[#1D1D1F]/[0.07]">
        <Layers className="h-4 w-4 text-[#0071E3] shrink-0" aria-hidden="true" />
        <span className="text-[13px] font-semibold tracking-[-0.01em] text-[#1D1D1F]">
          {isEncrypt ? "Tahapan FIPS-197" : "Tahapan InvCipher"}
        </span>
      </div>

      <nav className="flex flex-row gap-1.5 overflow-x-auto pb-1 lg:flex-col lg:overflow-visible lg:pb-0">
        {/* Key Expansion */}
        <button
          type="button"
          onClick={() => onSelectStage("key-expansion")}
          aria-pressed={selectedStage === "key-expansion"}
          className={`flex items-center justify-between gap-2 rounded-[12px] px-3 py-2 text-left text-[12.5px] whitespace-nowrap transition-all duration-150 cursor-pointer shrink-0 lg:w-full ${
            selectedStage === "key-expansion"
              ? "btn-apple-primary !rounded-[12px] font-semibold"
              : "font-medium text-[#1D1D1F]/80 hover:bg-white/80 hover:text-[#1D1D1F]"
          }`}
        >
          <span className="inline-flex items-center gap-2 min-w-0">
            <KeyRound className="h-3.5 w-3.5 shrink-0 opacity-85" aria-hidden="true" />
            <span className="truncate">Key Expansion</span>
          </span>
          <span
            className={`font-mono text-[10.5px] tabular-nums ${
              selectedStage === "key-expansion" ? "text-white/85" : "text-[#6E6E73]"
            }`}
          >
            K0–K10
          </span>
        </button>

        {/* Inisiasi / Round 0 / K0 */}
        <button
          type="button"
          onClick={() => onSelectStage(0)}
          aria-pressed={selectedStage === 0}
          className={`flex items-center justify-between gap-2 rounded-[12px] px-3 py-2 text-left text-[12.5px] whitespace-nowrap transition-all duration-150 cursor-pointer shrink-0 lg:w-full ${
            selectedStage === 0
              ? "btn-apple-primary !rounded-[12px] font-semibold"
              : "font-medium text-[#1D1D1F]/80 hover:bg-white/80 hover:text-[#1D1D1F]"
          }`}
        >
          <span className="inline-flex items-center gap-2 min-w-0">
            <Play className="h-3.5 w-3.5 shrink-0 opacity-85" aria-hidden="true" />
            <span className="truncate">
              {isEncrypt ? "Inisiasi / Round 0 / K0" : "Inisiasi / Round 0 / K10"}
            </span>
          </span>
        </button>

        <div className="hidden lg:block my-1 h-px bg-[#1D1D1F]/[0.06]" />

        {/* Main Rounds 1–9 */}
        {MAIN_ROUNDS.map((roundNum) => {
          const active = selectedStage === roundNum;
          const rkNum = isEncrypt ? roundNum : 10 - roundNum;
          return (
            <button
              key={roundNum}
              type="button"
              onClick={() => onSelectStage(roundNum)}
              aria-pressed={active}
              className={`flex items-center justify-between gap-2 rounded-[12px] px-3 py-2 text-left text-[12.5px] tabular-nums whitespace-nowrap transition-all duration-150 cursor-pointer shrink-0 lg:w-full ${
                active
                  ? "btn-apple-primary !rounded-[12px] font-semibold"
                  : "font-medium text-[#6E6E73] hover:bg-white/80 hover:text-[#1D1D1F]"
              }`}
            >
              <span>Ronde {roundNum}</span>
              <span
                className={`font-mono text-[11px] ${
                  active ? "text-white/90" : "text-[#6E6E73]/80"
                }`}
              >
                K{rkNum}
              </span>
            </button>
          );
        })}

        <div className="hidden lg:block my-1 h-px bg-[#1D1D1F]/[0.06]" />

        {/* Final Round 10 */}
        <button
          type="button"
          onClick={() => onSelectStage(10)}
          aria-pressed={selectedStage === 10}
          className={`flex items-center justify-between gap-2 rounded-[12px] px-3 py-2 text-left text-[12.5px] tabular-nums whitespace-nowrap transition-all duration-150 cursor-pointer shrink-0 lg:w-full ${
            selectedStage === 10
              ? "btn-apple-primary !rounded-[12px] font-semibold"
              : "font-medium text-[#1D1D1F]/80 hover:bg-white/80 hover:text-[#1D1D1F]"
          }`}
        >
          <span className="inline-flex items-center gap-2 min-w-0">
            <Flag className="h-3.5 w-3.5 shrink-0 opacity-85" aria-hidden="true" />
            <span>Ronde 10 (Final)</span>
          </span>
          <span
            className={`font-mono text-[11px] ${
              selectedStage === 10 ? "text-white/90" : "text-[#6E6E73]/80"
            }`}
          >
            {isEncrypt ? "K10" : "K0"}
          </span>
        </button>
      </nav>
    </aside>
  );
}
