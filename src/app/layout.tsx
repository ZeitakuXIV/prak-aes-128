import type { Metadata } from "next";
import { Geist, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-jetbrains-mono",
  subsets: ["latin"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "AESLab — AES-128 Encryption & Decryption Simulator",
  description:
    "Interactive NIST FIPS-197 AES-128 Cipher & InvCipher simulator with step-by-step Key Expansion, 4x4 state matrices, and round-trip verification.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="id"
      className={`${geistSans.variable} ${jetbrainsMono.variable} h-full antialiased scroll-smooth`}
    >
      <body className="min-h-full flex flex-col bg-[#F5F5F7] text-[#1D1D1F] font-sans overflow-x-clip selection:bg-[#0071E3]/15 selection:text-[#0071E3]">
        {children}
      </body>
    </html>
  );
}
