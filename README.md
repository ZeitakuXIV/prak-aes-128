# Project Praktikum Kriptografi 
## AESLab (AES-128)

AESLab merupakan aplikasi web interaktif untuk melakukan enkripsi dan dekripsi menggunakan algoritma **AES-128 (NIST FIPS-197)**. Aplikasi ini juga menyediakan visualisasi proses enkripsi dan dekripsi secara bertahap (*step-by-step trace*). Setiap proses dalam algoritma AES diimplementasikan dari awal, mulai dari aritmetika GF(2⁸), S-Box dan Inverse S-Box, KeyExpansion, SubBytes, ShiftRows, MixColumns, dan AddRoundKey, hingga mode operasi ECB dan CBC serta padding PKCS#7.

---

## Anggota Kelompok

| No | Nama | NPM | Peran / Kontribusi |
| :-: | :------ | :------ | :--- |
| 1 | M. Nurrizal Zid Maulana  | 140810240054 | Pengembangan backend, implementasi AES-128, API, dan pengujian unit |
| 2 | Ibnaty Farah Rabbany | 140810240022 | Pengujian fungsional, validasi hasil, dan penyusunan laporan |
| 3 | Aulia Fadhila Mumtaza | 140810240005 | Pengembangan frontend dan visualisasi proses AES |

---

## Fitur Utama

- **Implementasi AES-128 Mandiri (NIST FIPS-197):**
  - Mendukung enkripsi dan dekripsi 128-bit (`Nb = 4`, `Nk = 4`, `Nr = 10`).
  - Terverifikasi identik 100% dengan test vector standar **NIST FIPS-197 Appendix B**.
  - Mendukung mode **ECB** & **CBC** (dengan input IV manual atau acak CSPRNG) serta padding **None** & **PKCS#7**.
- **Step-by-Step Trace Interaktif (Blok Pertama):**
  - **Key Expansion (`K0–K10`):** Menampilkan rincian derivasi tiap kunci (`RotWord`, `SubWord`, `Rcon`, XOR) beserta **tabel AES S-Box (16×16)** yang meng-highlight 4 byte lookup aktif secara dinamis.
  - **Inisiasi / Round 0 (`K0` / `K10`):** Visualisasi matriks 4×4 `AddRoundKey` awal.
  - **Ronde 1–9 & Ronde 10 Final:** Menampilkan matriks state masuk dari ronde sebelumnya, kartu perhitungan tiap transformasi (`SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey`, serta inversnya pada mode dekripsi) lengkap hingga 16 byte, dan box hasil akhir pada Ronde 10.
- **Verifikasi Otomatis:** Tombol **Vektor NIST** untuk mengisi test vector standar dan tombol **Uji Dekripsi / Uji Enkripsi** untuk verifikasi *round-trip*.

---

## Panduan Menjalankan Aplikasi

### Prasyarat
- **Node.js** versi 20+ dan **npm**

### 1. Instalasi Dependency
Clone repository ini lalu masuk ke folder proyek dan jalankan:

```bash
npm install
```

### 2. Menjalankan Server Development
```bash
npm run dev
```
Buka browser dan akses:
- **Aplikasi Web (GUI):** [http://localhost:3000](http://localhost:3000)
- **Dokumentasi API (Swagger):** [http://localhost:3000/docs](http://localhost:3000/docs)

### 3. Menjalankan Unit Test (Verifikasi NIST & Oracle)
```bash
npm test
```

### 4. Build Produksi (Opsional)
```bash
npm run build
npm start
```

---

## Panduan Menggunakan Aplikasi

1. **Pilih Mode:** Gunakan switcher di bagian atas untuk memilih **Enkripsi (Cipher)** atau **Dekripsi (InvCipher)**.
2. **Masukkan Data & Kunci:**
   - Pilih format input (`Hexadecimal` atau `UTF-8 Text` untuk enkripsi; `Hexadecimal` atau `Base64` untuk dekripsi).
   - Masukkan **Cipher Key 128-bit** (32 karakter hex atau tepat 16 byte UTF-8).
   - Pilih **Mode Operasi** (`ECB` / `CBC`) dan **Padding** (`None` / `PKCS#7`). Jika memilih `CBC`, Anda bisa mengisi **IV (32 karakter hex)**, klik **Acak IV**, atau membiarkannya kosong saat enkripsi agar IV acak dibuat otomatis.
   - Klik **Vektor NIST** jika ingin langsung menguji test vector standar FIPS-197 Appendix B.
3. **Proses & Verifikasi:**
   - Klik **Enkripsi Sekarang** / **Dekripsi Sekarang** untuk melihat hasil pada panel sebelah kanan.
   - Klik **Uji Dekripsi** / **Uji Enkripsi** untuk membuktikan hasil enkripsi dapat didekripsi kembali 100% ke data semula.
4. **Telusuri Step-by-Step Trace:**
   - Gunakan **sidebar kiri (`Tahapan FIPS-197`)** untuk berpindah antara **Key Expansion**, **Inisiasi / Round 0**, **Ronde 1–9**, dan **Ronde 10 (Final)**.
   - Di menu **Key Expansion**, klik kartu `K0` sampai `K10` di bagian bawah untuk melihat matriks, langkah derivasi, dan highlight tabel S-Box untuk masing-masing round key.
   - Di tiap kartu transformasi ronde, gulir (*scroll*) mini box **PERHITUNGAN BYTE** untuk memeriksa seluruh 16 byte perhitungan.
