"use client";

interface TopNavbarProps {
  dataSource: "api" | "fallback" | null;
}

export function TopNavbar({ dataSource }: TopNavbarProps) {
  return (
    <header className="sticky top-0 z-40 h-14 w-full border-b border-[#1D1D1F]/[0.07] bg-white/72 backdrop-blur-md shadow-[inset_0_-1px_1px_rgba(255,255,255,0.9)]">
      <div className="mx-auto flex h-full max-w-[1160px] items-center justify-between gap-4 px-4 sm:px-6">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="text-[17px] font-bold tracking-[-0.3px] text-[#1D1D1F]">
            AESLab
          </span>
          <span className="rounded-full bg-[#0071E3]/10 px-2 py-[3px] font-mono text-[11px] font-bold text-[#0066CC] tabular-nums">
            AES-128
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span className="font-mono text-[11px] font-medium text-[#6E6E73]">
            Project Praktikum Kriptografi
          </span>
          {dataSource === "fallback" ? (
            <span className="hidden sm:inline rounded-full bg-[#0071E3]/10 px-2 py-0.5 font-mono text-[10px] font-medium text-[#0066CC]">
              Lokal
            </span>
          ) : null}
        </div>
      </div>
    </header>
  );
}
