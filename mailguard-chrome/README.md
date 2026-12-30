# MailGuard – Email Phishing Detection

Ekstensi Chrome (Manifest V3) yang menganalisis email yang sedang dibuka di **Gmail, Outlook/Microsoft 365, Yahoo Mail, Zoho Mail, dan webmail kantor** (opt-in per situs) dan memberi skor risiko 0–100 beserta bukti, penjelasan, dan rekomendasi tindakan. Analisis berjalan **lokal** (mode offline penuh). Threat intelligence eksternal bersifat **opsional**, mati secara default, dan butuh persetujuan eksplisit.

> MailGuard adalah alat bantu, bukan jaminan. Skor LOW bukan berarti email pasti aman, dan hasil PASS pada SPF/DKIM/DMARC tidak pernah dianggap jaminan.

## Instalasi

Ada dua paket yang dihasilkan dari kode yang sama (`npm run build` menulis ke `dist/`). Hanya `manifest.json` yang berbeda.

| Browser | Paket | Cara memasang |
|---|---|---|
| Chrome, Edge, Brave, Opera, Vivaldi (Chromium 114+) | `dist/mailguard-chromium` | Buka halaman ekstensi browser (`chrome://extensions`, `edge://extensions`, `brave://extensions`, `opera://extensions`, `vivaldi://extensions`), aktifkan **Developer mode**, klik **Load unpacked**, pilih folder yang berisi `manifest.json`. |
| Firefox 128+ | `dist/mailguard-firefox` | Buka `about:debugging#/runtime/this-firefox`, klik **Load Temporary Add-on**, pilih `manifest.json` di folder tersebut. **Pemasangan sementara dan hilang saat Firefox ditutup.** Untuk pemasangan permanen, paket harus ditandatangani Mozilla (unggah `mailguard-firefox.zip` sebagai add-on *unlisted* di addons.mozilla.org); Firefox rilis menolak add-on tanpa tanda tangan. |
| Safari (macOS) | belum tersedia | Butuh konversi dengan Xcode (`xcrun safari-web-extension-converter`) dan akun developer Apple. Belum dicoba. |

Setelah terpasang: buka webmail yang didukung (lihat bagian *Webmail yang didukung*) dan sebuah email. Panel MailGuard muncul di sudut halaman, dan ikon di toolbar menampilkan popup. Jika tab webmail sudah terbuka sebelum instalasi, muat ulang tabnya (atau tekan *Scan Current Email* di popup).

Folder `mailguard/` itu sendiri langsung bisa dimuat di browser Chromium tanpa build. Tidak ada dependensi runtime. Node.js hanya diperlukan untuk tes dan `npm run build`.

### Perbedaan di Firefox

- Firefox tidak punya service worker untuk ekstensi, jadi kode yang sama berjalan sebagai *event page* (`background.scripts`).
- Firefox tidak punya `storage.setAccessLevel`, jadi penyimpanan **tidak dikunci dari content script** seperti di Chromium. API key tetap terenkripsi di vault, tetapi lapisan pengamanan tambahan ini tidak ada di Firefox. Pengirim pesan tetap divalidasi.
- Penelusuran redirect memakai `webRequest` dan membaca `originUrl` (Chromium memakai `initiator`). Jalur Firefox ini ditulis dari dokumentasi dan **belum diuji di Firefox sungguhan**.
- **Status pengujian:** paket Chromium diuji di Chromium (tes unit, plus pengujian ekstensi dengan server redirect lokal). Paket Firefox hanya diperiksa lewat tes struktur manifest; belum pernah dijalankan di Firefox.

## Cara pakai

- **Otomatis**: saat email dibuka, MailGuard mengekstrak pengirim, subjek, tautan, metadata lampiran, dan (jika diizinkan) header, lalu menganalisis. Panel otomatis terbuka untuk hasil HIGH/CRITICAL.
- **Manual**: tombol *Analyze Email* di panel, atau *Scan Current Email* di popup.
- **Email mentah**: Dashboard → *Analyze email* → tempel sumber email (Gmail → ⋮ → *Show original* → *Copy to clipboard*) atau unggah `.eml`. Ada 10 sampel sintetis untuk dicoba.
- **Dashboard & pengaturan**: tombol *Dashboard* di popup (juga *Extension options*).

## Arsitektur

```
DOM webmail ──► content/ (adapter situs, extractor, observer, panel, highlighter, detector)
                 │  payload: sender, subject, links, hidden text, forms, attachment metadata
                 ▼
          background/service-worker.js ──► analyzer/engine.js  (fungsi murni: tanpa DOM/jaringan/storage)
                 │                              ├ sender-analyzer   ├ header-analyzer (SPF/DKIM/DMARC/ARC/Received)
                 │                              ├ content-analyzer  ├ url-analyzer
                 │                              ├ attachment-analyzer └ risk-engine (skor, kelas, rekomendasi)
                 ├─► storage/ (settings, statistik, riwayat, vault kunci API)
                 └─► threat-intelligence/ (opsional, setelah consent) ──► laporan diperbarui via MG_REPORT_UPDATED
popup/ dan dashboard/ hanya merender state dari service worker (ui/report-view.js).
```

Analisis dua fase: hasil lokal dikembalikan segera, pengayaan threat intelligence berjalan di belakang dan memperbarui laporan.

```
manifest.json
analyzer/              engine deteksi (ES module, tanpa API Chrome)
  data/                daftar brand, TLD mencurigakan, shortener, tipe file
background/            service worker, router pesan (pengirim divalidasi), pelacak redirect opt-in
content/               adapter webmail (Gmail, Outlook, Yahoo, Zoho, generik), extractor, highlighter, panel
popup/  dashboard/     UI
ui/                    renderer laporan bersama + tema CSS
ioc/                   impor daftar ancaman: parser TXT/CSV/XLSX, pembaca XLSX aman, penyimpanan IndexedDB
storage/               storage-manager, key-vault (AES-GCM)
threat-intelligence/   Safe Browsing, VirusTotal, URLhaus, PhishTank, AbuseIPDB, RDAP
scripts/               build.mjs: paket Chromium dan Firefox (zip tanpa dependensi)
samples/               10 email sintetis (.eml)
tests/                 suite uji Node (node:test + jsdom)
```

## Model penilaian risiko

- Tiap indikator punya **bobot yang dapat dikonfigurasi** (Dashboard → Settings → Risk-scoring weights) dan dapat dimatikan.
- Kontribusi efektif = bobot × confidence × pengali sensitivitas (0,8 / 1,0 / 1,2). Digabung dengan noisy-OR, `100·(1−Π(1−pᵢ))`, sehingga satu sinyal lemah tidak melonjakkan skor dan sinyal independen saling menguatkan.
- Indikator **korelasi** (`combo.*`), misalnya lure kredensial + tautan menipu, memberi bobot ekstra hanya bila kedua bukti benar-benar ada.
- Email yang hanya berisi kata kunci (tanpa sinyal pengirim/URL/lampiran/autentikasi) dibatasi di bawah HIGH.
- Lantai skor untuk bukti pasti, mis. URL terkonfirmasi berbahaya → ≥85, ekstensi ganda pada lampiran → ≥70.
- Kelas: LOW 0–19 · MODERATE 20–39 · HIGH 40–69 · CRITICAL 70–100.

Setiap temuan menyertakan bukti yang benar-benar ditemukan (teks/URL yang di-defang, bukan tautan aktif), penjelasan, dan bobot. Tidak ada temuan tanpa bukti.

## Cakupan deteksi

| Lapisan | Contoh |
|---|---|
| Pengirim | spoofing display name & eksekutif, Reply-To / Return-Path tidak cocok, typosquatting (homoglyph, leet, salah ketik, hyphen, brand+lure, TLD swap), domain freemail/acak/TLD berisiko, umur domain (RDAP, opsional) |
| Konten | urgensi, ancaman, permintaan keuangan, pencurian kredensial, reset password, verifikasi akun, social engineering (Inggris + Indonesia, sadar negasi), teks tersembunyi, form, iframe/skrip/handler, email hanya-gambar |
| URL | shortener, IP, punycode/IDN/homograf (campur aksara atau seluruh nama beraksara non-Latin yang terbaca seperti kata Latin), **pola struktur domain** (banyak tanda `-`, kata pancingan bertumpuk seperti `secure-login-verify`, `com`/`co-id` ditulis sebagai kata di dalam nama, domain palsu di depan domain asli seperti `bank.co.id.verify.example`, host sangat panjang atau terlalu banyak titik), **karakter tidak lazim** (titik/tanda hubung tiruan Unicode, karakter tak terlihat, garis bawah, angka sebagai huruf seperti `acc0unt`), subdomain berlapis, obfuscation (`@`, enkode ganda), http vs https, parameter open-redirect, teks≠tujuan, daftar blokir, daftar ancaman impor. Tujuan yang tersembunyi di dalam tautan (parameter, path, fragment, base64, enkode ganda, bersarang hingga 4 tingkat) dibongkar secara offline dan ditampilkan sebagai rantai. Pembungkus `google.com/url?q=` dibuka. |
| Lampiran | ekstensi berbahaya, ekstensi ganda, executable, makro Office, arsip, kontainer/HTML, MIME berbahaya atau tidak cocok dengan ekstensi, hash SHA-256/SHA-1 (atas permintaan) dibandingkan dengan daftar ancaman dan VirusTotal. **Tidak pernah dibuka, disimpan, atau dieksekusi** (lihat bagian Hash lampiran). |
| Autentikasi | SPF/DKIM/DMARC/ARC dengan penjelasan PASS/FAIL/SOFTFAIL/NONE, alignment relaxed, anomali rantai Received |

## Daftar ancaman (impor TXT / CSV / XLSX)

Tab **Threat lists** di dashboard mengimpor daftar domain, URL, IP, dan hash (SHA-256/SHA-1) berbahaya, misalnya ekspor tim keamanan, URLhaus, PhishTank, atau OpenPhish. Bentuk defanged (`hxxp://evil[.]com`) diterima. File dibaca dan diurai **di komputer Anda**, tidak diunggah. Daftar disimpan di IndexedDB (bukan `storage.local`), maksimum 25 MB per file, 250.000 entri per impor, 500.000 total.

- Pratinjau sebelum impor: jumlah per tipe, duplikat, tidak dikenali, dan entri yang ditolak oleh pagar pengaman.
- Pagar pengaman: domain platform besar, penyedia email, layanan email massal, dan domain resmi merek **ditolak** sebagai entri domain (cantumkan URL persisnya); sufiks publik, nama file, IP privat/dokumentasi, dan MD5 ditolak. Domain di *Trusted domains* Anda tidak pernah ditandai oleh daftar impor.
- Cocok dengan domain pengirim, tautan (termasuk target redirect tersembunyi), dan hash lampiran: skor minimal 80 (hash: 90).
- XLSX dibaca oleh pembaca internal yang aman (hanya nilai sel, tanpa evaluasi rumus, dengan batas ukuran dekompresi). Baris judul kolom dikenali, jadi kolom lain (mis. `urlhaus_link`) tidak ikut diimpor.
- Contoh sintetis ada di `samples/ioc/`.
- Daftar yang salah akan menghasilkan false positive. Impor hanya dari sumber tepercaya.

## Webmail yang didukung

| Situs | Cara aktif | Catatan |
|---|---|---|
| Gmail | bawaan | header mentah dan hash lampiran tersedia (best-effort) |
| Outlook / Microsoft 365 (`outlook.office.com`, `outlook.office365.com`, `outlook.live.com`, `outlook.cloud.microsoft`) | bawaan | tanpa header mentah / hash lampiran |
| Yahoo Mail (`mail.yahoo.com`) | bawaan | idem |
| Zoho Mail (`mail.zoho.com/.eu/.in/.com.au/.jp`) | bawaan | idem |
| Webmail kantor (Roundcube, Zimbra, OWA on-premises, cPanel, dll.) | **opt-in per situs** | buka situsnya, klik ikon MailGuard → *Enable on this site* (atau Dashboard → Settings → *Webmail sites*). Browser meminta izin untuk satu origin itu saja. Bisa dicabut kapan saja. |

## Highlighter (penanda stabilo)

Tautan dan frasa berisiko diberi warna seperti stabilo: **kuning = MODERATE, oranye = HIGH, merah = CRITICAL**. Tautan ditandai bila skor tautan itu sendiri (ambang yang sama dengan skor email: 20/40/70) mencapai level terpilih. Frasa ditandai bila temuan konten mencocokkannya dan skor email berada di level terpilih. Email LOW tidak ditandai. Pengaturan: Dashboard → Settings → *Highlighter pen* (aktif/nonaktif, dan level mana yang ditandai; default MODERATE + HIGH + CRITICAL). Permintaan awal hanya menyebut critical dan moderate; HIGH ikut ditandai secara default agar tautan berisiko tinggi tidak lolos sementara yang sedang ditandai. Matikan HIGH di pengaturan bila ingin persis dua level.

## Pola domain mencurigakan

Selain mencocokkan merek yang dikenal, MailGuard menilai cara nama domain dirangkai (`analyzer/domain-patterns.js`), tanpa daftar merek:

| Indikator | Memicu bila | Contoh |
|---|---|---|
| `url.domain-structure` | 3 tanda `-` atau lebih; dua kata pancingan atau lebih dalam satu nama; `com`/`co-id`/`dot` sebagai kata di dalam nama; domain tampak utuh di depan domain asli; host > 60 karakter atau ≥ 6 bagian; tanda `-` ganda/di tepi | `secure-login-verify-account.example`, `bca-co-id-verifikasi.example`, `mybank.co.id.verify-now.example` |
| `url.unusual-chars` | titik atau tanda hubung tiruan (U+FF0E, U+2010 dst.), karakter tak terlihat, garis bawah, angka yang menggantikan huruf sehingga terbaca kata pancingan | `acc0unt-s3curity.example`, `my_bank.example` |
| `url.homograph` | nama beraksara non-Latin yang seluruh hurufnya mirip huruf Latin (tanpa perlu cocok merek), atau campur aksara | nama Cyrillic yang terbaca "cope" |

Setiap temuan memuat bukti persisnya. Domain milik merek resmi, domain tepercaya, dan layanan pengirim email dikecualikan. Perubahan kecil: nama beraksara Cyrillic di bawah TLD Latin (mis. `яндекс.com`) tidak lagi dihitung sebagai campur aksara, karena TLD bukan bagian nama. Ini sebelumnya salah ditandai homograf.

Batasan: ini heuristik. Domain sah dengan banyak tanda `-` (mis. nama organisasi panjang) bisa terpicu sebagai sinyal lemah; bobotnya sengaja moderat dan digabung dengan sinyal lain, bukan dasar tunggal.

## Hash lampiran

Hash dihitung **atas permintaan**: tombol *Compute attachment hashes* di panel Gmail (atau otomatis bila diaktifkan di Settings, default mati), saat menganalisis `.eml`/teks yang ditempel di dashboard, dan kartu *Check a file (hash)* untuk file dari komputer. Isi file hanya dimuat ke memori untuk menghitung SHA-256/SHA-1, lalu dibuang; tidak pernah dibuka, dirender, disimpan, atau dieksekusi. Di Gmail, file dibaca lewat sesi Gmail Anda sendiri (GET, hanya `https://mail.google.com`). Batas ukuran default 25 MB.

Hash dicocokkan dengan daftar ancaman Anda dan, bila VirusTotal serta *file-hash lookup* aktif, dengan VirusTotal (`GET /files/{sha256}`): hanya SHA-256 yang dikirim, bukan file atau namanya. Hash tidak dikenal bukan bukti aman, dan hash hanya cocok untuk file yang persis sama dengan yang sudah diketahui.

## Pemeriksaan redirect

1. **Offline, selalu aktif**: tujuan yang tertanam di tautan dibongkar dan rantainya ditampilkan di laporan.
2. **VirusTotal (opsional)**: bila VirusTotal aktif, akhir tautan menurut crawler VirusTotal ditampilkan dan dicocokkan dengan daftar ancaman. Tanpa permintaan tambahan.
3. **Penelusuran aktif (opsional, default mati)**: tombol *Trace redirects…* per tautan. Satu permintaan HEAD (GET bila ditolak, isi dibatalkan) tanpa cookie dan referrer, hop demi hop diamati lewat `webRequest` (hanya baca). Hanya http/https; localhost, host internal, IP privat, IPv6 literal, dan redirect ke sana ditolak sebelum dikirim; maksimum 10 hop, batas waktu 8 detik, satu per satu. Mengaktifkannya meminta izin opsional `webRequest` dan akses http/https, dan **server tujuan akan melihat alamat IP Anda**. Hasilnya informatif dan tidak mengubah skor.

## Privasi & keamanan

- **Lokal dulu.** Isi email, subjek, dan alamat tidak pernah dikirim keluar. Riwayat tidak menyimpan isi email atau URL penuh. Pilihan riwayat: *standard* / *minimal* (hanya domain) / *off*.
- **Threat intelligence = opt-in** dengan dialog persetujuan, per-provider, dan hanya meminta izin host provider yang diaktifkan (`optional_host_permissions`). Yang dikirim hanya URL/domain hasil ekstraksi (dan SHA-256 file yang Anda hash, bila lookup hash VirusTotal aktif), sesuai mode *URL detail*: domain-only / tanpa query (default) / penuh. Host layanan email dan host privat tidak pernah dikirim. Permintaan memakai `credentials: omit` dan `no-referrer`.
- **Kunci API** tidak ada di source. Disimpan terenkripsi AES-GCM-256: mode perangkat (kunci non-extractable di IndexedDB) atau mode passphrase (PBKDF2-SHA256 310 ribu iterasi; kunci turunan hanya di `chrome.storage.session`). Tidak ada pesan yang mengembalikan kunci ke UI.
- **Izin minimal**: `storage`, `scripting`, dan host webmail yang disebut satu per satu di manifest (Gmail, Outlook, Yahoo, Zoho). Webmail kantor lain **tidak** mendapat akses sampai Anda mengaktifkannya per situs; ekstensi tidak pernah meminta akses ke semua website untuk membaca email. Tidak ada `tabs`, `<all_urls>`, atau `unsafe-eval`. Catatan: `ui/mailguard.css` dibuat *web accessible* untuk `https://*/*` agar panel bisa tampil di situs yang Anda aktifkan sendiri; berkas itu hanya stylesheet, tetapi situs mana pun bisa mendeteksi bahwa ekstensi terpasang (Chromium memakai `use_dynamic_url` untuk mempersulitnya).
- **Anti-XSS**: tidak ada `innerHTML`/`eval`; semua konten email dirender sebagai `textContent`; atribut `href/src/style/on*` diblokir; URL ditampilkan sebagai teks inert yang di-defang. HTML email hanya di-parse oleh `DOMParser` (inert) untuk menghitung fitur, tidak pernah dirender atau dieksekusi.
- Panel dalam halaman memakai shadow root tertutup. Content script tidak bisa membaca storage ekstensi (`TRUSTED_CONTEXTS`). Pengirim pesan divalidasi: pesan privileged hanya dari halaman ekstensi sendiri.
- Ekstensi **tidak pernah** mengirim, membalas, menghapus, atau mengubah email.

## Menyiapkan threat intelligence (opsional)

Dashboard → Settings → *Threat intelligence*: (1) centang persetujuan, (2) aktifkan master toggle, (3) aktifkan provider (Chrome akan meminta izin host provider tersebut), (4) tempel API key lalu *Test connection*.

| Provider | Kunci | Catatan |
|---|---|---|
| Google Safe Browsing | API key | Lookup v4 |
| VirusTotal | API key | Hanya lookup reputasi (bukan upload), dibatasi 4 permintaan/menit |
| URLhaus (abuse.ch) | Auth-Key | |
| PhishTank | opsional | Pendaftaran app key baru mungkin ditutup |
| AbuseIPDB | API key | Untuk IP pada rantai Received / URL berbasis IP |
| Domain age (RDAP) | tidak perlu | Umur domain pengirim |

Hasil di-cache (bersih 2 jam) untuk menghemat kuota. Jika provider gagal atau kunci tidak ada, analisis lokal tetap berjalan dan laporan menyebutkan provider mana yang tidak terjangkau.

## Tampilan & kecepatan peringatan

Seluruh antarmuka (popup, panel di halaman email, dasbor) berbahasa Indonesia dengan gaya brutalist/siber. Warna kartu mengikuti tingkat risiko: hijau = RENDAH, kuning = SEDANG, oranye = TINGGI, merah = KRITIS. Warna tidak berdiri sendiri: setiap tingkat juga punya simbol (✓ ! ▲ ✕) dan kata.

Urutan laporan: **vonis** (tingkat, skor, satu kalimat perintah) → **Kenapa?** (3 alasan teratas dengan bukti) → **Yang sebaiknya Anda lakukan** → rincian (temuan, tautan, lampiran, SPF/DKIM/DMARC, intelijen, teknis) yang dilipat.

Vonis tidak pernah menunggu animasi atau pekerjaan lain: laporan dirender langsung, animasi hanya ada pada tombol saat menunggu (dan mati bila `prefers-reduced-motion`). Header asli Gmail untuk SPF/DKIM/DMARC diambil *setelah* vonis awal tampil, lalu skor diperbarui. Jeda deteksi perubahan email 150 md.

## Pengujian

```bash
npm install     # hanya jsdom dan fake-indexeddb (devDependency)
npm run build   # membuat dist/mailguard-chromium(.zip) dan dist/mailguard-firefox(.zip)
npm test        # 109 tes: engine, 10 sampel, DOM/Gmail fixture, adapter webmail, highlighter, pola domain, XSS, service worker, keamanan statis, daftar ancaman, hash, redirect
npm run check   # cek sintaks seluruh file
```

Sampel di `samples/` seluruhnya sintetis (domain `.example`, IP dokumentasi RFC 5737, tanpa data pengguna nyata): normal, phishing kredensial, display-name spoofing (BEC), shortener + IP + open redirect, punycode/homograf, lampiran berbahaya (hanya metadata, isi base64 placeholder tidak berbahaya), kegagalan SPF/DKIM/DMARC, notifikasi keamanan sah dengan kata kunci phishing, newsletter sah (false positive), dan phishing bank berbahasa Indonesia.

## Batasan yang perlu diketahui

- **Selector Gmail bersifat best-effort.** Gmail mengubah DOM-nya tanpa pemberitahuan. Ekstraktor memakai daftar selector berlapis dengan fallback dan teruji pada fixture, tetapi **belum diuji pada Gmail live** dalam pengembangan ini. Jika Gmail berubah, tombol manual dan fitur *Analyze email* (tempel/.eml) tetap berfungsi.
- **Pengambilan header via "Show original"** (`?view=om`) juga best-effort dan belum diuji pada Gmail live. Bila gagal, lapisan autentikasi dilaporkan sebagai "tidak tersedia", bukan ditebak.
- MailGuard **membaca** hasil `Authentication-Results` dari server penerima. Ia tidak memverifikasi ulang tanda tangan DKIM dan tidak melakukan query DNS.
- Domain terdaftar (registrable domain) dihitung dengan pendekatan internal, bukan Public Suffix List penuh. Domain dengan sufiks langka bisa keliru dikelompokkan.
- Tautan **tidak pernah diikuti secara otomatis**. Tanpa penelusuran aktif (opsional, per klik), redirect hanya diketahui dari struktur URL dan laporan VirusTotal. Redirect di sisi server atau JavaScript yang bergantung pada cookie/User-Agent bisa berbeda dari hasil penelusuran, dan DNS rebinding tidak dapat dicegah dari dalam ekstensi.
- **Pengambilan lampiran Gmail dan penelusuran redirect belum diuji pada Gmail live.** Penelusuran redirect diuji di Chromium dengan server lokal; pengambilan lampiran diuji hanya pada fixture. Jika Gmail menolak pengambilan, status hash menjadi *unavailable*; gunakan kartu *Check a file* sebagai jalur andal.
- Detail endpoint URLhaus dan PhishTank mengikuti dokumentasi publik; verifikasi dengan kunci Anda sendiri lewat tombol *Test connection*.
- Heuristik tetap bisa salah: ada kemungkinan false positive dan false negative. Gunakan skor sebagai pertimbangan tambahan, bukan satu-satunya dasar keputusan.
- **Selector Outlook, Yahoo, Zoho, dan webmail kantor adalah best-effort dan baru diuji pada fixture DOM sintetis**, belum pada akun live. Selector memakai atribut stabil/ARIA lebih dulu, tetapi layout bisa berubah; bila tidak ada email terdeteksi, MailGuard melaporkan "tidak ada email terbuka" dan tidak menebak. Untuk situs yang tidak dikenal dipakai heuristik umum (Roundcube, Zimbra, OWA on-premises, lalu pola generik) sehingga akurasi ekstraksi pengirim/subjek bisa lebih rendah.
- Di situs selain Gmail, **header mentah (SPF/DKIM/DMARC) dan hash lampiran tidak tersedia** (tidak ada pengambilan otomatis); lapisan autentikasi dilaporkan "tidak tersedia". Tempel sumber email di dashboard bila butuh analisis header penuh.
- Webmail kantor hanya **https://**. Preview-pane berbasis iframe (mis. Roundcube klasik) tidak dimasuki; buka email di tampilan penuh. Aktivasi di Firefox belum diuji.
- **Highlighter**: penanda teks memakai CSS Custom Highlight API (Chrome/Edge 105+, Firefox 140+); di browser lama hanya tautan yang ditandai. Hanya tampilan yang berubah (atribut `data-mg-hl` pada tautan dan highlight CSS); email tidak diubah, tautan tetap berfungsi. Penanda dipasang ulang bila situs merender ulang email, tetapi perilaku ini belum diuji di situs live. Hanya frasa yang benar-benar dicocokkan temuan konten (dan tautan yang punya bukti) yang ditandai.
