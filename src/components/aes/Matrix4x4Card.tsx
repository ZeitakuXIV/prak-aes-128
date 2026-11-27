"use client";

import type { Matrix4x4 } from "@/lib/crypto/types";

interface Matrix4x4CardProps {
  matrix: Matrix4x4;
  label?: string;
  variant?: "default" | "accent" | "dark" | "compact";
  centeredLabel?: boolean;
}

export function Matrix4x4Card({
  matrix,
  label,
  variant = "default",
  centeredLabel = false,
}: Matrix4x4CardProps) {
  const isDark = variant === "dark";
  const isAccent = variant === "accent";
  const isCompact = variant === "compact";

  const cellBase = isCompact
    ? "h-8 text-[12px] rounded-[8px]"
    : "h-10 text-[13px] rounded-[9px]";

  const cellStyle = isDark
    ? "bg-white/[0.08] text-white border border-white/12"
    : isAccent
      ? "bg-[#0071E3]/[0.09] text-[#0066CC] border border-[#0071E3]/28 font-medium shadow-[inset_0_1px_1px_rgba(255,255,255,0.75)]"
      : "bg-white/92 text-[#1D1D1F] border border-[#D9DBE0] font-medium shadow-[inset_0_1px_1px_rgba(255,255,255,0.75)]";

  return (
    <div className="min-w-0">
      {label ? (
        <div
          className={`mb-2 text-[11px] font-medium text-[#6E6E73] ${
            centeredLabel ? "text-center" : ""
          } ${isDark ? "text-[#A1A1A6]" : ""}`}
        >
          {label}
        </div>
      ) : null}
      <div
        className={`grid grid-cols-4 ${isCompact ? "gap-1.5" : "gap-1.5"}`}
        role="grid"
        aria-label={label ?? "Matriks State 4x4"}
      >
        {matrix.map((row, rIdx) =>
          row.map((byte, cIdx) => (
            <div
              key={`${rIdx}-${cIdx}`}
              role="gridcell"
              className={`flex items-center justify-center font-mono tabular-nums uppercase select-all ${cellBase} ${cellStyle}`}
            >
              {byte}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
