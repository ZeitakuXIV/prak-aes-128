"use client";

import { AlertCircle, CheckCircle2, X } from "lucide-react";

export interface ToastState {
  id: number;
  type: "success" | "error";
  title: string;
  message: string;
}

interface ToastNotificationProps {
  toast: ToastState | null;
  onClose: () => void;
}

export function ToastNotification({ toast, onClose }: ToastNotificationProps) {
  if (!toast) return null;

  const isSuccess = toast.type === "success";

  return (
    <div
      role={isSuccess ? "status" : "alert"}
      aria-live={isSuccess ? "polite" : "assertive"}
      className="fixed top-[70px] right-4 sm:right-6 z-50 w-[calc(100vw-2rem)] max-w-[380px]"
    >
      <div
        className={`flex items-start gap-3 rounded-[18px] border p-4 backdrop-blur-2xl shadow-[inset_0_1.5px_2px_rgba(255,255,255,0.95),0_12px_32px_-8px_rgba(29,29,31,0.18)] ${
          isSuccess
            ? "border-[#0071E3]/25 bg-white/90 text-[#1D1D1F]"
            : "border-red-500/30 bg-white/95 text-[#1D1D1F]"
        }`}
      >
        <div
          className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full ${
            isSuccess
              ? "bg-[#0071E3]/10 text-[#0066CC]"
              : "bg-red-500/10 text-red-600"
          }`}
        >
          {isSuccess ? (
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
          ) : (
            <AlertCircle className="h-4 w-4" aria-hidden="true" />
          )}
        </div>

        <div className="min-w-0 flex-1">
          <p className="text-[13.5px] font-semibold text-[#1D1D1F]">
            {toast.title}
          </p>
          <p className="mt-0.5 text-[12.5px] leading-snug text-[#6E6E73] break-words">
            {toast.message}
          </p>
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Tutup notifikasi"
          className="rounded-full p-1 text-[#6E6E73] transition-colors hover:bg-[#1D1D1F]/[0.06] hover:text-[#1D1D1F] cursor-pointer"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
