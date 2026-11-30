"use client";

import { Grid3x3 } from "lucide-react";
import { SBOX } from "@/lib/crypto/gf256";

interface SboxLookupTableProps {
  rotWordHex: string;
  subWordHex: string;
  wordLabel?: string;
}

const HEX_DIGITS = [
  "0",
  "1",
  "2",
  "3",
  "4",
  "5",
  "6",
  "7",
  "8",
  "9",
  "A",
  "B",
  "C",
  "D",
  "E",
  "F",
] as const;

export function SboxLookupTable({
  rotWordHex,
  subWordHex,
  wordLabel,
}: SboxLookupTableProps) {
  const cleanRot = rotWordHex.replace(/\s+/g, "").toUpperCase();
  const cleanSub = subWordHex.replace(/\s+/g, "").toUpperCase();

  const lookups: Array<{
    order: number;
    inHex: string;
    row: number;
    col: number;
    outHex: string;
    index: number;
  }> = [];

  for (let i = 0; i < 4; i++) {
    const inHex = cleanRot.slice(i * 2, i * 2 + 2);
    if (inHex.length !== 2) continue;
    const byteVal = parseInt(inHex, 16);
    if (Number.isNaN(byteVal)) continue;
    const row = (byteVal >> 4) & 0xf;
    const col = byteVal & 0xf;
    const outHex = SBOX[byteVal].toString(16).padStart(2, "0").toUpperCase();
    lookups.push({
      order: i + 1,
      inHex,
      row,
      col,
      outHex,
      index: byteVal,
    });
  }

  const activeIndices = new Map<number, number[]>();
  const activeRows = new Set<number>();
  const activeCols = new Set<number>();

  for (const item of lookups) {
    activeRows.add(item.row);
    activeCols.add(item.col);
    const prev = activeIndices.get(item.index) ?? [];
    prev.push(item.order);
    activeIndices.set(item.index, prev);
  }

  return (
    <div className="rounded-[16px] border border-[#1D1D1F]/[0.07] bg-white/75 p-4 space-y-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] bg-[#0071E3]/10 text-[#0066CC]">
            <Grid3x3 className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-[13px] font-bold text-[#1D1D1F]">
              Tabel AES S-Box (16×16) — Referensi SubWord
              {wordLabel ? ` (${wordLabel})` : ""}
            </h3>
          </div>
        </div>
        <span className="rounded-full border border-[#0071E3]/25 bg-[#0071E3]/[0.08] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#0066CC] tabular-nums">
          SubWord = {cleanSub}
        </span>
      </div>

      {/* 4 Lookup Mapping Chips */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {lookups.map((item) => (
          <div
            key={`${item.order}-${item.inHex}`}
            className="flex items-center justify-between gap-2 rounded-[10px] border border-[#0071E3]/25 bg-[#0071E3]/[0.06] px-2.5 py-1.5 font-mono text-[11.5px] tabular-nums"
          >
            <span className="text-[#6E6E73]">
              SBox[
              <span className="font-bold text-[#1D1D1F]">{item.inHex}</span>]
            </span>
            <span className="font-bold text-[#0066CC]">→ {item.outHex}</span>
          </div>
        ))}
      </div>

      {/* 16x16 S-Box Matrix */}
      <div className="overflow-x-auto">
        <table
          className="w-full min-w-[540px] border-separate border-spacing-[2px] text-center font-mono text-[10.5px] tabular-nums"
          aria-label="Tabel AES S-Box 16x16"
        >
          <thead>
            <tr>
              <th className="h-6 w-7 rounded-[5px] bg-[#F5F5F7] text-[9.5px] font-semibold text-[#6E6E73]">
                R\C
              </th>
              {HEX_DIGITS.map((hex, cIdx) => {
                const colHit = activeCols.has(cIdx);
                return (
                  <th
                    key={hex}
                    className={`h-6 rounded-[5px] font-semibold ${
                      colHit
                        ? "bg-[#0071E3]/15 text-[#0066CC]"
                        : "bg-[#F5F5F7] text-[#6E6E73]"
                    }`}
                  >
                    {hex}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {HEX_DIGITS.map((rowHex, rIdx) => {
              const rowHit = activeRows.has(rIdx);
              return (
                <tr key={rowHex}>
                  <th
                    className={`h-6 w-7 rounded-[5px] font-semibold ${
                      rowHit
                        ? "bg-[#0071E3]/15 text-[#0066CC]"
                        : "bg-[#F5F5F7] text-[#6E6E73]"
                    }`}
                  >
                    {rowHex}
                  </th>
                  {HEX_DIGITS.map((colHex, cIdx) => {
                    const idx = rIdx * 16 + cIdx;
                    const valHex = SBOX[idx]
                      .toString(16)
                      .padStart(2, "0")
                      .toUpperCase();
                    const hitOrders = activeIndices.get(idx);
                    const isHit = Boolean(hitOrders);

                    return (
                      <td
                        key={colHex}
                        title={`S-Box[${rowHex}${colHex}] = ${valHex}`}
                        className={`h-6 rounded-[5px] transition-colors ${
                          isHit
                            ? "bg-[#0071E3] font-bold text-white shadow-[0_2px_6px_rgba(0,113,227,0.35)] ring-1 ring-[#0071E3]"
                            : rowHit || activeCols.has(cIdx)
                              ? "bg-[#0071E3]/[0.03] text-[#1D1D1F]/70"
                              : "bg-[#F5F5F7]/55 text-[#6E6E73]"
                        }`}
                      >
                        {valHex}
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
