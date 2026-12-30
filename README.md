# MailGuard – Deteksi Phishing Email

Ekstensi browser (Manifest V3) yang memeriksa email yang sedang Anda buka dan memberi **skor risiko 0–100** lengkap dengan bukti, penjelasan, dan saran tindakan, **sebelum** Anda mengeklik tautan atau membuka lampiran. Seluruh tampilan berbahasa Indonesia.

> **Penting:** MailGuard adalah alat bantu, bukan jaminan. Risiko RENDAH tidak berarti email pasti aman, dan hasil SPF/DKIM/DMARC "lolos" tidak pernah dianggap jaminan.

## Fitur utama

- **Vonis pertama, rincian belakangan.** Tingkat risiko, skor, dan satu kalimat perintah tampil lebih dulu. Lalu 3 alasan teratas, langkah yang disarankan, dan rincian teknis yang bisa dibuka.
- **Warna mengikuti level ancaman**, selalu disertai simbol dan teks:

  | Level | Skor | Warna | Arti singkat |
  |---|---|---|---|
  | RENDAH ✓ | < 20 | hijau | Tidak ada tanda bahaya yang kuat |
  | SEDANG ! | 20–39 | kuning | Ada tanda mencurigakan, periksa dulu |
  | TINGGI ▲ | 40–69 | oranye | Kemungkinan besar berbahaya |
  | KRITIS ✕ | ≥ 70 | merah | Jangan klik, jangan buka lampiran |

- **Analisis multi-indikator:** pengirim (pemalsuan merek/nama, domain mirip), isi pesan (desakan, permintaan kata sandi/OTP), tautan (pemendek, pengalihan tersembunyi, teks tautan tidak cocok), lampiran (ekstensi ganda, makro, file program), dan autentikasi (SPF/DKIM/DMARC).
- **Deteksi pola domain:** serangan homograf (huruf mirip dari alfabet lain), tanda `-` atau `.` yang tidak wajar, dan karakter tak lazim.
- **Stabilo di dalam email:** tautan dan kalimat berbahaya ditandai kuning (sedang), oranye (tinggi), merah (kritis). Hanya tampilan, isi email tidak diubah.
- **Webmail yang didukung:** Gmail, Outlook/Microsoft 365, Yahoo Mail, Zoho Mail. Webmail kantor (Roundcube, Zimbra, Outlook Web App lokal, dll.) bisa diaktifkan **satu situs satu kali** dengan izin dari Anda.
- **Impor daftar ancaman** (TXT/CSV/XLSX), **hash lampiran** (SHA-256), dan **penelusuran pengalihan** atas permintaan Anda.
- **Intelijen ancaman (opsional, mati secara bawaan):** Google Safe Browsing, VirusTotal, URLhaus, PhishTank, AbuseIPDB, RDAP.

## Instalasi (tanpa Chrome Web Store)

Ekstensi ini belum ada di toko resmi, jadi dipasang secara manual. Prosesnya sekitar satu menit.

### Chrome, Edge, Brave, Opera

1. Unduh `mailguard-chromium.zip` dari halaman **[Releases](../../releases)** repositori ini, lalu **ekstrak** ke sebuah folder yang tetap Anda simpan (jangan dihapus setelah dipasang).
2. Buka halaman ekstensi:
   - Chrome: `chrome://extensions`
   - Edge: `edge://extensions`
   - Brave: `brave://extensions`
   - Opera: `opera://extensions`
3. Aktifkan **Mode pengembang** (*Developer mode*).
4. Klik **Muat yang belum dipaketkan** (*Load unpacked*) dan pilih folder hasil ekstrak (yang berisi `manifest.json`).
5. Sematkan ikon MailGuard di toolbar agar mudah diakses.

### Firefox

1. Unduh `mailguard-firefox.zip` dari **Releases** dan ekstrak.
2. Buka `about:debugging#/runtime/this-firefox`.
3. Klik **Muat Pengaya Sementara** (*Load Temporary Add-on*) dan pilih berkas `manifest.json` di folder hasil ekstrak.

> Di Firefox, pemasangan sementara **hilang saat browser ditutup** dan harus diulang. Pemasangan permanen memerlukan paket yang ditandatangani Mozilla.

### Dari kode sumber

```bash
git clone https://github.com/<username>/mailguard.git
cd mailguard
npm test          # opsional: menjalankan tes
npm run build     # opsional: membuat dist/mailguard-chromium.zip dan dist/mailguard-firefox.zip
```

Untuk Chrome, Anda juga bisa langsung memilih folder hasil `git clone` pada langkah **Muat yang belum dipaketkan**. Tidak ada dependensi saat dijalankan; Node.js hanya dibutuhkan untuk tes dan build.

> Ganti `<username>` dengan nama akun GitHub Anda.

### Memperbarui

Unduh paket versi terbaru, ekstrak menimpa folder lama, lalu di halaman ekstensi klik tombol **muat ulang** pada kartu MailGuard.

## Cara pakai

1. **Buka webmail dan buka sebuah email.** MailGuard memeriksanya otomatis. Panel muncul di pojok halaman dan terbuka sendiri untuk level TINGGI dan KRITIS.
2. **Lihat warnanya.** Hijau, kuning, oranye, atau merah, ditambah kalimat perintah di bagian atas kartu.
3. **Ikuti bagian "Yang sebaiknya Anda lakukan".** Buka bagian "Semua temuan", "Tautan", atau "Lampiran" bila ingin tahu alasannya.
4. **Cek manual kapan saja** lewat tombol **Periksa email** di panel atau popup.

Bila Gmail sudah terbuka sebelum ekstensi dipasang, muat ulang tabnya sekali.

### Memeriksa email dari sumber mentah

Buka **Dasbor → Analisis Email**, lalu tempelkan sumber email atau unggah berkas `.eml`. Di Gmail, sumbernya ada di menu ⋮ → **Tampilkan asli** → salin. Cara ini memberi pemeriksaan SPF/DKIM/DMARC yang paling lengkap. Tersedia 10 contoh email sintetis untuk mencoba.

### Mengaktifkan webmail kantor

1. Buka webmail perusahaan Anda (harus `https://`).
2. Klik ikon MailGuard → **Aktifkan di situs ini**.
3. Browser akan meminta izin **hanya untuk situs itu**. MailGuard tidak pernah meminta akses ke semua situs.
4. Untuk mencabut: ikon MailGuard → **Nonaktifkan di situs ini**.

### Dasbor

Klik **Dasbor** di popup. Isinya: Ringkasan (status dan statistik), Riwayat, Analisis Email, Daftar Ancaman (impor/ekspor), dan Pengaturan (sensitivitas, stabilo, bobot deteksi, situs webmail, kunci API).

## Privasi dan keamanan

- Analisis berjalan **lokal di perangkat Anda**. Secara bawaan tidak ada data yang keluar.
- Layanan luar hanya dipakai bila Anda **mengaktifkannya dan menyetujui**. Isi email, subjek, pengirim, dan isi lampiran **tidak pernah dikirim**. Yang dikirim hanya URL, domain, IP, atau hash file yang daftar persisnya bisa Anda lihat di laporan.
- **Lampiran tidak pernah dibuka atau dijalankan.** Hash dihitung di memori atas permintaan Anda.
- MailGuard **tidak mengirim, mengubah, atau menghapus** email Anda.
- Kunci API disimpan terenkripsi di penyimpanan ekstensi dan tidak ditanam di kode sumber. Sandi atau token email tidak pernah disimpan.
- Seluruh teks yang ditampilkan disanitasi. Tidak memakai `eval` dan tidak mengeksekusi HTML email.

## Batasan yang perlu diketahui

- Pembacaan email di setiap webmail bergantung pada struktur halamannya. Gmail, Outlook, Yahoo, dan Zoho diuji dengan halaman tiruan, **belum dengan akun sungguhan**, dan perubahan tampilan webmail dapat membuat pembacaan gagal.
- Versi Firefox dibuat tetapi belum diuji menyeluruh.
- Heuristik bisa salah: ada kemungkinan email sah ditandai (positif palsu) dan phishing baru lolos. Angka akurasi belum diukur secara resmi.
- Penandaan kalimat memakai CSS Custom Highlight API (Chrome/Edge 105+, Firefox 140+); penandaan tautan berfungsi di mana saja.
- Halaman phishing yang sangat baru sering belum tercatat di layanan intelijen, sehingga hasil "bersih" bukan bukti aman.

## Pengembangan

```bash
npm test            # seluruh tes (Node + jsdom)
npm run check       # pemeriksaan sintaks semua berkas
npm run build       # paket Chromium dan Firefox di dist/
```

Struktur singkat: `analyzer/` (mesin deteksi murni), `background/` (service worker), `content/` (integrasi webmail), `popup/` dan `dashboard/` (antarmuka), `ui/` (renderer dan tema bersama), `storage/`, `threat-intelligence/`, `ioc/`, `samples/`, `tests/`.

Semua email sampel bersifat **sintetis**. Jangan memakai email pribadi atau data pengguna asli untuk pengujian atau laporan masalah.

## Kontribusi dan laporan masalah

Buka **Issues** untuk melaporkan bug atau positif palsu. Sertakan nama webmail, versi browser, dan, bila bisa, contoh email yang sudah disamarkan. Jangan melampirkan email asli yang berisi data pribadi.

## Lisensi

Tambahkan berkas `LICENSE` sesuai pilihan Anda (misalnya MIT) sebelum repositori dibuat publik. Tanpa lisensi, kode secara hukum belum boleh dipakai ulang orang lain.
