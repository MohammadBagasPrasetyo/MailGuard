/**
 * MailGuard detection configuration.
 *
 * Every indicator has a configurable base weight (0-100 "points" at full
 * confidence). Users can override weights in Settings -> Detection weights;
 * overrides are stored in chrome.storage and passed to computeRisk().
 *
 * Scoring model (see risk-engine.js):
 *   effective_i = weight_i * confidence_i * sensitivity
 *   score       = 100 * (1 - PRODUCT(1 - effective_i / 100))      (noisy-OR)
 * plus correlation indicators ("combo.*"), a content-only cap and floors.
 */

export const ENGINE_VERSION = '1.0.0';

export const THRESHOLDS = Object.freeze({ moderate: 20, high: 40, critical: 70 });

export const LEVELS = Object.freeze({
  LOW: { key: 'LOW', label: 'RISIKO RENDAH', min: 0, max: 19 },
  MODERATE: { key: 'MODERATE', label: 'RISIKO SEDANG', min: 20, max: 39 },
  HIGH: { key: 'HIGH', label: 'RISIKO TINGGI', min: 40, max: 69 },
  CRITICAL: { key: 'CRITICAL', label: 'RISIKO KRITIS', min: 70, max: 100 },
});

export function classify(score) {
  const s = Math.round(Number(score) || 0);
  if (s >= THRESHOLDS.critical) return LEVELS.CRITICAL;
  if (s >= THRESHOLDS.high) return LEVELS.HIGH;
  if (s >= THRESHOLDS.moderate) return LEVELS.MODERATE;
  return LEVELS.LOW;
}

export const SENSITIVITY = Object.freeze({
  low: { multiplier: 0.8, contentOnlyCap: 29 },
  balanced: { multiplier: 1.0, contentOnlyCap: 34 },
  high: { multiplier: 1.2, contentOnlyCap: 39 },
});

/** Minimum score once a given indicator fires with at least `minConfidence`. */
export const FLOORS = Object.freeze({
  'intel.malicious-url-confirmed': { score: 85, minConfidence: 0.8 },
  'intel.malicious-url-flagged': { score: 55, minConfidence: 0.8 },
  'intel.file-hash-malicious': { score: 90, minConfidence: 0.8 },
  'url.user-blocklisted': { score: 80, minConfidence: 0.8 },
  'sender.user-blocklisted': { score: 80, minConfidence: 0.8 },
  'attachment.double-extension': { score: 70, minConfidence: 0.8 },
  'attachment.obfuscated-name': { score: 60, minConfidence: 0.8 },
  'content.password-field': { score: 55, minConfidence: 0.8 },
  'sender.ioc-match': { score: 80, minConfidence: 0.8 },
  'url.ioc-match': { score: 80, minConfidence: 0.8 },
  'attachment.hash-match': { score: 90, minConfidence: 0.8 },
});

/**
 * Indicator catalogue.
 *  category : sender | content | url | attachment | auth | intel | correlation
 *  weight   : base points at confidence 1.0
 *  explain  : why this matters (shown to the user)
 *  actions  : recommendation tags (see ACTIONS)
 */
export const INDICATORS = {
  /* ---------------------------- Sender ---------------------------- */
  'sender.display-name-impersonation': {
    category: 'sender', weight: 35, title: "Nama pengirim menyamar sebagai merek ternama",
    explain: "Nama tampilan mengaku sebagai organisasi terkenal, tetapi alamat pengirimnya memakai domain yang tidak dipakai organisasi itu. Aplikasi email menampilkan nama pengirim paling menonjol, sehingga ini trik penyamaran yang umum.",
    actions: ['verify-channel', 'report'],
  },
  'sender.display-name-email-mismatch': {
    category: 'sender', weight: 40, title: "Nama pengirim memuat alamat email yang berbeda",
    explain: "Nama tampilan sendiri memuat alamat email atau domain yang berbeda dari alamat pengirim sebenarnya, sehingga pesan tampak berasal dari tempat lain.",
    actions: ['verify-channel', 'report'],
  },
  'sender.executive-impersonation': {
    category: 'sender', weight: 22, title: "Gelar pimpinan atau pejabat dari email gratisan",
    explain: "Nama pengirim memakai gelar pimpinan atau pejabat, padahal pesan dikirim dari kotak email gratis. Ini ciri khas penipuan yang menyamar sebagai atasan (business email compromise).",
    actions: ['verify-channel', 'verify-payment'],
  },
  'sender.freemail-authority': {
    category: 'sender', weight: 18, title: "Nama terkesan resmi, tetapi dikirim dari email gratisan",
    explain: "Bagian seperti dukungan, keamanan, atau penagihan hampir tidak pernah mengirim dari email gratis seperti Gmail atau Outlook.com.",
    actions: ['verify-channel'],
  },
  'sender.lookalike-domain': {
    category: 'sender', weight: 55, title: "Domain pengirim meniru merek ternama",
    explain: "Domain pengirim mirip merek ternama atau domain yang Anda lindungi (salah ketik, huruf ditukar, karakter serupa, atau merek ditambah kata lain), tetapi bukan milik merek itu.",
    actions: ['verify-channel', 'report', 'no-links'],
  },
  'sender.suspicious-domain': {
    category: 'sender', weight: 15, title: "Domain pengirim punya ciri mencurigakan",
    explain: "Domain pengirim memiliki ciri yang lazim pada infrastruktur sekali pakai atau berbahaya: TLD yang sering disalahgunakan, nama tampak acak, banyak tanda hubung atau angka, alamat IP, atau platform hosting gratis.",
    actions: ['verify-channel'],
  },
  'sender.idn-homograph': {
    category: 'sender', weight: 45, title: "Domain pengirim memakai huruf yang tampak sama (IDN/punycode)",
    explain: "Domain pengirim berisi huruf non-Latin atau punycode yang bisa tampak sama dengan huruf Latin biasa (serangan homograf).",
    actions: ['verify-channel', 'report', 'no-links'],
  },
  'sender.reply-to-mismatch': {
    category: 'sender', weight: 30, title: "Alamat balasan berbeda dari pengirim",
    explain: "Balasan Anda akan terkirim ke domain yang berbeda dari domain pengirim. Penyerang memakai ini agar korban membalas ke mereka, sementara alamat pengirim tampak sah.",
    actions: ['verify-channel'],
  },
  'sender.return-path-mismatch': {
    category: 'sender', weight: 12, title: "Alamat pantulan (Return-Path) berbeda dari domain pengirim",
    explain: "Alamat teknis untuk email pantulan milik domain lain. Ini wajar untuk layanan surat massal, tetapi bisa juga tanda pemalsuan, terutama bila autentikasi gagal.",
    actions: ['check-headers'],
  },
  'sender.invalid-sender': {
    category: 'sender', weight: 20, title: "Alamat pengirim kosong atau tidak valid",
    explain: "Alamat pengirim tidak bisa dibaca sebagai alamat email yang valid, sehingga pengirim tidak dapat diverifikasi.",
    actions: ['verify-channel'],
  },
  'sender.user-blocklisted': {
    category: 'sender', weight: 90, title: "Domain pengirim ada di daftar blokir Anda",
    explain: "Domain ini ada di daftar blokir yang Anda atur di pengaturan MailGuard.",
    actions: ['report', 'delete'],
  },
  'sender.ioc-match': {
    category: 'sender', weight: 90, title: "Domain pengirim ada di daftar ancaman impor",
    explain: "Domain pengirim tercantum di daftar ancaman yang Anda impor ke MailGuard (misalnya dari tim keamanan atau daftar blokir publik). Domain yang tercantum dianggap berbahaya.",
    actions: ['report', 'delete'],
  },

  /* ---------------------------- Content --------------------------- */
  'content.urgency': {
    category: 'content', weight: 14, title: "Bahasa yang mendesak",
    explain: "Pesan phishing berusaha membuat Anda bertindak sebelum sempat berpikir. Tekanan waktu adalah teknik manipulasi yang paling umum.",
    actions: ['slow-down'],
  },
  'content.threat': {
    category: 'content', weight: 18, title: "Bahasa yang mengancam",
    explain: "Pesan mengancam akan menangguhkan atau menutup akun, memberi denda, atau menempuh jalur hukum agar Anda terdorong bertindak.",
    actions: ['slow-down', 'verify-channel'],
  },
  'content.financial-request': {
    category: 'content', weight: 22, title: "Permintaan uang atau pembayaran",
    explain: "Pesan meminta pembayaran, transfer, perubahan data rekening, kartu hadiah, atau kripto, atau menyebut biaya dan tagihan.",
    actions: ['verify-payment'],
  },
  'content.credential-harvest': {
    category: 'content', weight: 28, title: "Meminta kata sandi atau kode rahasia",
    explain: "Pesan meminta Anda memasukkan atau mengirim kata sandi, kode sekali pakai (OTP), PIN, nomor kartu, atau rahasia sejenis. Layanan resmi tidak meminta ini lewat email.",
    actions: ['no-credentials', 'no-links'],
  },
  'content.password-reset': {
    category: 'content', weight: 14, title: "Ajakan reset atau perpanjangan kata sandi",
    explain: "Pemberitahuan reset kata sandi atau \"kata sandi kedaluwarsa\" yang tidak Anda minta sering dipakai untuk menggiring korban ke halaman login palsu. Abaikan peringatan ini jika Anda memang baru meminta reset.",
    actions: ['no-links', 'no-credentials'],
  },
  'content.account-verification': {
    category: 'content', weight: 18, title: "Permintaan verifikasi akun",
    explain: "Pesan meminta Anda memverifikasi, mengonfirmasi, atau membuka blokir akun atau identitas. Ini dalih yang umum untuk mencuri data login.",
    actions: ['no-links', 'no-credentials'],
  },
  'content.social-engineering': {
    category: 'content', weight: 16, title: "Pola manipulasi psikologis",
    explain: "Pesan memakai pola manipulasi seperti meminta dirahasiakan, tekanan dari pihak berwenang, hadiah, pemberitahuan paket gagal kirim, atau dukungan teknis palsu.",
    actions: ['slow-down', 'verify-channel'],
  },
  'content.generic-greeting': {
    category: 'content', weight: 5, title: "Sapaan umum",
    explain: "Pesan menyapa Anda secara umum (misalnya \"Pelanggan yang terhormat\") dan bukan dengan nama, ciri khas phishing massal.",
    actions: [],
  },
  'content.brand-mismatch': {
    category: 'content', weight: 20, title: "Merek disebut di teks, tetapi bukan pengirim atau tautannya",
    explain: "Teks membahas merek ternama dalam konteks akun atau pembayaran, tetapi pengirim maupun tautannya tidak ada yang milik merek itu.",
    actions: ['verify-channel', 'no-links'],
  },
  'content.obfuscated-text': {
    category: 'content', weight: 18, title: "Teks disamarkan (campur aksara atau karakter tak terlihat)",
    explain: "Kata-kata mencampur huruf Latin dengan huruf Cyrillic/Yunani yang mirip, atau berisi karakter tak terlihat. Ini dipakai untuk mengelabui filter spam dan pendeteksi kata kunci.",
    actions: ['report'],
  },
  'content.hidden-text': {
    category: 'content', weight: 20, title: "Teks tersembunyi di isi email",
    explain: "Teks disembunyikan dengan CSS (ukuran huruf nol, putih di atas putih, atau di luar layar). Penyerang memakainya untuk mengelabui filter; teks pratinjau pendek yang tersembunyi umum pada newsletter yang sah.",
    actions: ['report'],
  },
  'content.suspicious-html': {
    category: 'content', weight: 16, title: "Elemen HTML mencurigakan",
    explain: "Email berisi elemen seperti iframe, skrip, meta-refresh, <base>, objek tersemat, atau penangan kejadian yang jarang dipakai email sah.",
    actions: ['report'],
  },
  'content.form-element': {
    category: 'content', weight: 24, title: "Formulir HTML di dalam email",
    explain: "Email berisi formulir yang bisa mengirim data langsung. Layanan resmi mengarahkan ke situs webnya, bukan mengumpulkan data di dalam email.",
    actions: ['no-credentials'],
  },
  'content.password-field': {
    category: 'content', weight: 55, title: "Kolom kata sandi di dalam email",
    explain: "Email berisi kolom untuk mengisi kata sandi atau rahasia. Tidak ada layanan sah yang mengumpulkan kata sandi di dalam email.",
    actions: ['no-credentials', 'report', 'delete'],
  },
  'content.image-only': {
    category: 'content', weight: 10, title: "Email hanya gambar dengan tautan",
    explain: "Isi yang terlihat hampir seluruhnya berupa gambar yang bertautan. Ini menyembunyikan teks dari filter dan dari Anda.",
    actions: ['no-links'],
  },
  'content.archive-password-hint': {
    category: 'content', weight: 14, title: "Kata sandi untuk arsip terlampir diberikan",
    explain: "Pesan memberi kata sandi untuk arsip atau file terlampir. Ini mencegah pemindai keamanan memeriksa isinya.",
    actions: ['no-attachments'],
  },
  'content.qr-code-lure': {
    category: 'content', weight: 12, title: "Ajakan memindai kode QR",
    explain: "Pesan meminta Anda memindai kode QR. Kode QR menyembunyikan tujuan dari filter email dan dari Anda (\"quishing\").",
    actions: ['no-links'],
  },

  /* ------------------------------ URL ----------------------------- */
  'url.shortener': {
    category: 'url', weight: 22, title: "Pemendek tautan",
    explain: "Tujuan sebenarnya disembunyikan di balik layanan pemendek tautan. MailGuard tidak pernah membuka tautan, sehingga tujuannya tidak bisa diverifikasi.",
    actions: ['no-links'],
  },
  'url.ip-address': {
    category: 'url', weight: 32, title: "Tautan menuju alamat IP",
    explain: "Organisasi sah menautkan ke nama domain, bukan alamat IP mentah.",
    actions: ['no-links'],
  },
  'url.punycode-idn': {
    category: 'url', weight: 28, title: "Tautan memakai domain internasional (punycode)",
    explain: "Domain disandikan dengan punycode (xn--) atau berisi karakter non-ASCII, yang bisa menyembunyikan nama aslinya.",
    actions: ['no-links'],
  },
  'url.homograph': {
    category: 'url', weight: 50, title: "Domain tautan memakai huruf yang tampak sama (homograf)",
    explain: "Domain tautan mencampur aksara atau memakai huruf yang tampak identik dengan huruf Latin untuk menyamar sebagai domain lain.",
    actions: ['no-links', 'report'],
  },
  'url.lookalike-brand': {
    category: 'url', weight: 48, title: "Domain tautan meniru merek ternama",
    explain: "Tautan menuju domain yang mirip merek ternama (salah ketik, huruf ditukar, atau merek ditambah kata lain), tetapi bukan milik merek itu.",
    actions: ['no-links', 'report'],
  },
  'url.suspicious-subdomain': {
    category: 'url', weight: 36, title: "Struktur subdomain menyesatkan",
    explain: "Nama merek atau kata seperti \"login\" muncul di subdomain, padahal domain utamanya milik pihak lain (misalnya paypal.com.evil.example).",
    actions: ['no-links', 'report'],
  },
  'url.obfuscation': {
    category: 'url', weight: 30, title: "Alamat tautan disamarkan",
    explain: "Alamat memakai trik seperti nama pengguna (@) sebelum host, penulisan IP dalam angka/heksadesimal/oktal, enkode persen yang berlebihan, atau port tak lazim untuk menyamarkan tujuannya.",
    actions: ['no-links'],
  },
  'url.insecure-http': {
    category: 'url', weight: 8, title: "Tautan tanpa enkripsi (HTTP)",
    explain: "Tautan tidak memakai HTTPS, sehingga apa pun yang diisi di halaman itu bisa dibaca atau diubah di perjalanan.",
    actions: [],
  },
  'url.redirect-param': {
    category: 'url', weight: 16, title: "Tautan memuat pengalihan tersembunyi",
    explain: "Alamat membawa alamat lain sebagai parameter. Pola ini dipakai pada pengalihan terbuka (open redirect) untuk menyamarkan tujuan berbahaya lewat domain yang tepercaya.",
    actions: ['no-links'],
  },
  'url.link-text-mismatch': {
    category: 'url', weight: 45, title: "Teks tautan tidak cocok dengan tujuannya",
    explain: "Teks tautan yang terlihat menampilkan satu domain atau merek, tetapi tautannya menuju tempat lain. Ini tautan menyesatkan yang klasik.",
    actions: ['no-links', 'report'],
  },
  'url.sender-domain-mismatch': {
    category: 'url', weight: 8, title: "Tautan menuju domain yang tak terkait pengirim",
    explain: "Tidak ada satu pun tautan yang sedomain dengan pengirim. Ini umum pada layanan surat massal, tetapi perlu dicatat bersama sinyal lain.",
    actions: [],
  },
  'url.suspicious-tld': {
    category: 'url', weight: 12, title: "Tautan memakai TLD yang sering disalahgunakan",
    explain: "Sebagian domain tingkat atas (TLD) mayoritas dipakai untuk situs sekali pakai atau berbahaya.",
    actions: ['no-links'],
  },
  'url.free-hosting': {
    category: 'url', weight: 18, title: "Tautan di hosting gratis atau layanan tunnel",
    explain: "Kit phishing sering dipasang di pembuat situs gratis, hosting statis, dan layanan tunnel. Banyak yang sah, jadi ini sinyal lemah bila berdiri sendiri.",
    actions: ['no-links'],
  },
  'url.credential-path': {
    category: 'url', weight: 14, title: "Kata login atau verifikasi pada tautan di domain tak terkait",
    explain: "Alamat tautan memuat kata seperti login, verify, atau secure pada domain yang bukan layanan yang dikenal.",
    actions: ['no-links'],
  },
  'url.domain-structure': {
    category: 'url', weight: 26, title: "Susunan nama domain janggal (tanda hubung, titik, kata kunci bertumpuk)",
    explain: "Nama domain dirangkai seperti pola phishing: banyak tanda hubung, beberapa kata bergaya login/verifikasi, \"com\" atau \"co-id\" ditulis di dalam nama, atau domain yang tampak asli ditaruh di depan domain sebenarnya. Situs sah jarang berbentuk seperti ini.",
    actions: ['no-links', 'report'],
  },
  'url.unusual-chars': {
    category: 'url', weight: 36, title: "Karakter tak lazim pada domain",
    explain: "Nama host memuat karakter yang meniru tanda baca (titik atau tanda hubung tiruan), karakter tersembunyi, garis bawah, atau angka sebagai pengganti huruf (misalnya acc0unt). Ini dipakai agar domain palsu terbaca seperti yang asli.",
    actions: ['no-links', 'report'],
  },
  'url.random-domain': {
    category: 'url', weight: 15, title: "Domain tampak dibuat acak",
    explain: "Nama domain tampak dibuat mesin (acak, sedikit huruf vokal, banyak angka).",
    actions: ['no-links'],
  },
  'url.dangerous-download': {
    category: 'url', weight: 30, title: "Tautan mengunduh program, skrip, atau arsip",
    explain: "Alamat tautan mengarah ke jenis file yang bisa menjalankan kode atau menyembunyikan malware.",
    actions: ['no-links', 'no-attachments'],
  },
  'url.dangerous-scheme': {
    category: 'url', weight: 50, title: "Tautan memakai skema URL berbahaya",
    explain: "Tautan memakai javascript:, data:, atau vbscript:, yang bisa menjalankan kode atau mengirim konten tersemat.",
    actions: ['no-links', 'report'],
  },
  'url.user-blocklisted': {
    category: 'url', weight: 90, title: "Domain tautan ada di daftar blokir Anda",
    explain: "Domain sebuah tautan cocok dengan daftar blokir yang Anda atur di pengaturan MailGuard.",
    actions: ['no-links', 'report'],
  },
  'url.ioc-match': {
    category: 'url', weight: 90, title: "Tautan cocok dengan daftar ancaman impor",
    explain: "Sebuah tautan di email ini (domain, URL persis, atau alamat IP-nya) tercantum di daftar ancaman yang Anda impor ke MailGuard. Penyedia daftar telah melaporkannya sebagai berbahaya.",
    actions: ['no-links', 'report'],
  },

  /* --------------------------- Attachments ------------------------- */
  'attachment.hash-match': {
    category: 'attachment', weight: 95, title: "Hash lampiran cocok dengan file berbahaya yang diketahui",
    explain: "Hash kriptografi (SHA-256 / SHA-1) lampiran cocok dengan entri di daftar ancaman yang Anda impor: file yang persis sama ini telah dilaporkan berbahaya.",
    actions: ['no-attachments', 'report', 'delete'],
  },
  'attachment.executable': {
    category: 'attachment', weight: 55, title: "Lampiran program atau skrip",
    explain: "Jenis lampiran ini bisa menjalankan kode di komputer Anda (program, installer, skrip, pintasan).",
    actions: ['no-attachments', 'report', 'delete'],
  },
  'attachment.double-extension': {
    category: 'attachment', weight: 60, title: "Ekstensi file ganda",
    explain: "Nama file tampak seperti dokumen biasa (misalnya invoice.pdf) tetapi berakhiran ekstensi lain yang berbahaya (misalnya invoice.pdf.exe).",
    actions: ['no-attachments', 'report', 'delete'],
  },
  'attachment.macro-document': {
    category: 'attachment', weight: 35, title: "Dokumen Office berisi makro",
    explain: "Dokumen berisi makro (.docm, .xlsm, dan sejenisnya) dapat menjalankan kode saat makro diaktifkan dan sering dipakai untuk menyebar malware.",
    actions: ['no-attachments'],
  },
  'attachment.archive': {
    category: 'attachment', weight: 14, title: "Lampiran arsip",
    explain: "Arsip dapat menyembunyikan file berbahaya dari pemindai, terutama bila diberi kata sandi.",
    actions: ['no-attachments'],
  },
  'attachment.container-image': {
    category: 'attachment', weight: 35, title: "Lampiran citra disk",
    explain: "Citra disk (ISO, IMG, VHD, DMG) dipakai untuk melewati perlindungan unduhan dan menyebar malware.",
    actions: ['no-attachments', 'report'],
  },
  'attachment.html-file': {
    category: 'attachment', weight: 28, title: "Lampiran HTML atau SVG",
    explain: "Lampiran HTML atau SVG dapat berisi halaman login palsu lengkap atau skrip yang berjalan di komputer Anda.",
    actions: ['no-attachments', 'report'],
  },
  'attachment.mime-mismatch': {
    category: 'attachment', weight: 30, title: "Ekstensi file tidak cocok dengan jenis yang dinyatakan",
    explain: "Jenis konten yang dinyatakan bertentangan dengan ekstensi file, yang bisa menandakan isi file disamarkan.",
    actions: ['no-attachments'],
  },
  'attachment.dangerous-mime': {
    category: 'attachment', weight: 40, title: "Jenis MIME yang berpotensi berbahaya",
    explain: "Jenis MIME yang dinyatakan termasuk program, skrip, atau format lain yang membawa kode.",
    actions: ['no-attachments', 'report'],
  },
  'attachment.obfuscated-name': {
    category: 'attachment', weight: 50, title: "Nama file lampiran disamarkan",
    explain: "Nama file memakai karakter pembalik arah tulisan (right-to-left), banyak spasi berturut-turut, atau titik di akhir untuk menyamarkan ekstensi aslinya.",
    actions: ['no-attachments', 'report', 'delete'],
  },
  'attachment.legacy-office': {
    category: 'attachment', weight: 6, title: "Format Office lama",
    explain: "Format Office lama (.doc, .xls, .ppt) dapat berisi makro tanpa perubahan ekstensi yang terlihat.",
    actions: [],
  },

  /* ------------------------ Authentication ------------------------- */
  'auth.spf-fail': {
    category: 'auth', weight: 35, title: "Autentikasi SPF gagal",
    explain: "Server pengirim tidak diizinkan oleh kebijakan SPF domain pengirim (FAIL). Ini tanda kuat pemalsuan.",
    actions: ['verify-channel', 'check-headers'],
  },
  'auth.spf-softfail': {
    category: 'auth', weight: 20, title: "SPF gagal ringan (soft-fail)",
    explain: "Server pengirim kemungkinan tidak diizinkan oleh kebijakan SPF domain (SOFTFAIL). Pemilik domain tidak menyarankan, tetapi belum melarang, server ini.",
    actions: ['verify-channel'],
  },
  'auth.spf-none': {
    category: 'auth', weight: 8, title: "SPF tidak tersedia atau netral",
    explain: "Domain tidak memiliki kebijakan SPF yang dapat dipakai (NONE / NEUTRAL / galat), sehingga server pengirim tidak dapat divalidasi.",
    actions: [],
  },
  'auth.dkim-fail': {
    category: 'auth', weight: 30, title: "Tanda tangan DKIM gagal",
    explain: "Tanda tangan kriptografi DKIM tidak valid, sehingga pesan mungkin sudah diubah atau dipalsukan.",
    actions: ['verify-channel', 'check-headers'],
  },
  'auth.dkim-missing': {
    category: 'auth', weight: 6, title: "Tidak ada tanda tangan DKIM",
    explain: "Pesan tidak membawa tanda tangan DKIM yang valid, sehingga asal dan keutuhannya tidak terbukti secara kriptografi.",
    actions: [],
  },
  'auth.dmarc-fail': {
    category: 'auth', weight: 45, title: "Autentikasi DMARC gagal",
    explain: "Pesan gagal DMARC: tidak terautentikasi dan tidak selaras dengan domain pada alamat pengirim yang terlihat. Ini tanda teknis paling jelas dari pemalsuan alamat pengirim.",
    actions: ['verify-channel', 'report', 'check-headers'],
  },
  'auth.dmarc-missing': {
    category: 'auth', weight: 6, title: "Tidak ada hasil DMARC",
    explain: "Tidak ada hasil DMARC, sehingga domain pengirim tidak terlindungi dari pemalsuan.",
    actions: [],
  },
  'auth.alignment-failure': {
    category: 'auth', weight: 25, title: "Domain terautentikasi tidak selaras dengan domain pengirim",
    explain: "SPF atau DKIM lolos untuk domain yang berbeda dari domain di alamat pengirim. Lolos untuk domain lain tidak membuktikan pengirim yang terlihat itu asli.",
    actions: ['verify-channel', 'check-headers'],
  },
  'auth.arc-fail': {
    category: 'auth', weight: 18, title: "Validasi rantai ARC gagal",
    explain: "Rantai ARC (Authenticated Received Chain), yang menjaga hasil autentikasi saat email diteruskan, tidak valid.",
    actions: ['check-headers'],
  },
  'header.received-anomaly': {
    category: 'auth', weight: 8, title: "Keganjilan pada rantai Received",
    explain: "Cap waktu pada rantai Received tidak konsisten atau jalurnya tampak dipalsukan, yang bisa terjadi bila header dimanipulasi.",
    actions: ['check-headers'],
  },

  /* ------------------------ Threat intelligence -------------------- */
  'intel.malicious-url-confirmed': {
    category: 'intel', weight: 90, title: "Tautan terkonfirmasi berbahaya oleh intelijen ancaman",
    explain: "Setidaknya satu sumber intelijen ancaman mencantumkan tautan di email ini sebagai malware atau phishing.",
    actions: ['no-links', 'report', 'delete'],
  },
  'intel.malicious-url-flagged': {
    category: 'intel', weight: 60, title: "Tautan ditandai oleh intelijen ancaman",
    explain: "Sumber intelijen ancaman menandai tautan atau domain (oleh beberapa mesin, pernah tercantum, atau laporan yang belum diverifikasi). Anggap berbahaya sampai terbukti sebaliknya.",
    actions: ['no-links', 'report'],
  },
  'intel.file-hash-malicious': {
    category: 'intel', weight: 95, title: "Hash lampiran ditandai berbahaya oleh VirusTotal",
    explain: "SHA-256 lampiran dikenal VirusTotal dan banyak mesin antivirus mendeteksi file yang persis sama ini sebagai berbahaya.",
    actions: ['no-attachments', 'report', 'delete'],
  },
  'intel.file-hash-suspicious': {
    category: 'intel', weight: 45, title: "Hash lampiran ditandai oleh beberapa mesin VirusTotal",
    explain: "Beberapa mesin antivirus menandai file yang persis sama. Bisa deteksi sungguhan atau salah deteksi; jangan dibuka sebelum diverifikasi.",
    actions: ['no-attachments', 'verify-channel'],
  },
  'intel.domain-new': {
    category: 'intel', weight: 35, title: "Domain baru didaftarkan (kurang dari 30 hari)",
    explain: "Domain phishing biasanya didaftarkan beberapa hari sebelum dipakai. Data pendaftaran berasal dari catatan RDAP publik.",
    actions: ['verify-channel', 'no-links'],
  },
  'intel.domain-young': {
    category: 'intel', weight: 18, title: "Domain baru-baru ini didaftarkan (kurang dari 90 hari)",
    explain: "Domain baru berumur beberapa pekan. Ini umum pada infrastruktur berbahaya, tetapi juga pada bisnis baru.",
    actions: ['verify-channel'],
  },
  'intel.ip-abuse-high': {
    category: 'intel', weight: 28, title: "IP asal memiliki reputasi penyalahgunaan tinggi",
    explain: "Sebuah alamat IP di jalur pengiriman memiliki skor kepercayaan penyalahgunaan yang tinggi di AbuseIPDB.",
    actions: ['report'],
  },
  'intel.ip-abuse-medium': {
    category: 'intel', weight: 12, title: "IP asal memiliki beberapa laporan penyalahgunaan",
    explain: "Sebuah alamat IP di jalur pengiriman memiliki laporan penyalahgunaan tingkat sedang di AbuseIPDB.",
    actions: [],
  },

  /* ---------------------- Correlation (combined signals) ----------- */
  'combo.credential-lure-deceptive-link': {
    category: 'correlation', weight: 40, title: "Pancingan data login digabung tautan menyesatkan",
    explain: "Bahasa yang meminta Anda masuk, memverifikasi, atau mereset sesuatu muncul bersama tautan yang disamarkan, dipalsukan, atau menuju domain mencurigakan.",
    groups: [
      ['content.credential-harvest', 'content.account-verification', 'content.password-reset', 'content.urgency', 'content.threat'],
      ['url.link-text-mismatch', 'url.lookalike-brand', 'url.homograph', 'url.suspicious-subdomain', 'url.ip-address', 'url.obfuscation', 'url.punycode-idn', 'url.shortener', 'url.credential-path', 'url.domain-structure', 'url.unusual-chars'],
    ],
    actions: ['no-links', 'no-credentials', 'report'],
  },
  'combo.spoofed-sender-failed-auth': {
    category: 'correlation', weight: 35, title: "Pengirim palsu dengan autentikasi gagal",
    explain: "Pesan menyamar sebagai pengirim tepercaya dan juga gagal pemeriksaan autentikasi. Ini kuat menunjukkan pemalsuan, bukan sekadar salah konfigurasi.",
    groups: [
      ['sender.display-name-impersonation', 'sender.lookalike-domain', 'sender.display-name-email-mismatch', 'sender.idn-homograph'],
      ['auth.spf-fail', 'auth.dmarc-fail', 'auth.dkim-fail', 'auth.alignment-failure', 'auth.spf-softfail'],
    ],
    actions: ['verify-channel', 'report'],
  },
  'combo.bec-pattern': {
    category: 'correlation', weight: 40, title: "Pola penipuan menyamar sebagai atasan (BEC)",
    explain: "Permintaan pembayaran atau perubahan rekening datang dari pengirim bernada pejabat, email gratis, atau yang balasannya dialihkan: ciri penipuan atasan dan penipuan faktur.",
    groups: [
      ['sender.executive-impersonation', 'sender.freemail-authority', 'sender.reply-to-mismatch', 'sender.display-name-impersonation', 'sender.lookalike-domain'],
      ['content.financial-request'],
    ],
    actions: ['verify-payment', 'verify-channel'],
  },
  'combo.impersonation-credential-request': {
    category: 'correlation', weight: 35, title: "Menyamar sebagai merek sambil meminta data login",
    explain: "Pesan yang menyamar sebagai merek ternama juga meminta Anda masuk, memverifikasi, atau menyerahkan informasi.",
    groups: [
      ['sender.display-name-impersonation', 'sender.lookalike-domain', 'content.brand-mismatch', 'sender.idn-homograph'],
      ['content.credential-harvest', 'content.account-verification', 'content.password-reset', 'content.password-field', 'content.form-element'],
    ],
    actions: ['no-credentials', 'report'],
  },
  'combo.attachment-lure': {
    category: 'correlation', weight: 35, title: "Lampiran berisiko digabung bahasa pancingan",
    explain: "Jenis lampiran berisiko dikirim bersama bahasa desakan, pembayaran, atau manipulasi yang mendorong Anda membukanya.",
    groups: [
      ['attachment.executable', 'attachment.double-extension', 'attachment.macro-document', 'attachment.html-file', 'attachment.archive', 'attachment.container-image', 'attachment.obfuscated-name', 'attachment.dangerous-mime', 'attachment.mime-mismatch'],
      ['content.urgency', 'content.social-engineering', 'content.financial-request', 'content.archive-password-hint', 'content.threat', 'content.account-verification'],
    ],
    actions: ['no-attachments', 'report'],
  },
  'combo.multi-layer': {
    category: 'correlation', weight: 15, title: "Beberapa kelompok sinyal independen sepakat",
    explain: "Indikator ditemukan di setidaknya tiga area yang independen (pengirim, tautan, isi, lampiran, autentikasi). Kesepakatan independen jauh lebih kuat daripada satu temuan tunggal.",
    special: 'multi-layer',
    actions: [],
  },
};

/** Recommended-action texts keyed by tag. */
export const ACTIONS = {
  'no-links': 'Jangan klik tautan yang mencurigakan. Ketik sendiri alamat resmi organisasinya di browser.',
  'no-credentials': 'Jangan berikan kata sandi, kode sekali pakai (OTP), PIN, atau data kartu.',
  'no-attachments': 'Jangan buka, unduh, atau jalankan lampirannya.',
  'verify-channel': 'Pastikan pengirimnya lewat jalur resmi yang sudah Anda percaya (bukan kontak di dalam email ini).',
  'verify-payment': 'Konfirmasi setiap permintaan pembayaran atau perubahan rekening lewat telepon ke nomor yang sudah Anda miliki sebelum mengirim uang.',
  'slow-down': 'Tekanan waktu adalah taktik manipulasi. Luangkan waktu dan tanyakan ke rekan atau organisasi terkait sebelum bertindak.',
  'check-headers': 'Periksa header lengkap pesan ("Tampilkan asli" di Gmail) untuk memastikan dari mana pesan benar-benar berasal.',
  'report': 'Laporkan email ini sebagai phishing (Gmail: menu ⋮ → "Laporkan phishing") dan, di kantor, beri tahu tim keamanan Anda.',
  'delete': 'Hapus email setelah dilaporkan.',
};

export const LEVEL_ACTIONS = {
  LOW: ['Tidak ditemukan tanda kuat, tetapi tetap waspada: analisis ini bersifat heuristik dan bukan jaminan aman.'],
  MODERATE: ['Perlakukan email ini dengan hati-hati dan pastikan hal yang tak terduga sebelum bertindak.'],
  HIGH: ['Jangan berinteraksi dengan email ini sebelum pengirimnya diverifikasi lewat jalur lain.'],
  CRITICAL: [
    'Jangan klik tautan, buka lampiran, atau membalas.',
    'Jika Anda sudah terlanjur berinteraksi: ganti kata sandi yang terdampak, aktifkan autentikasi multifaktor, dan beri tahu tim keamanan atau bank Anda.',
  ],
};

export const ACTION_PRIORITY = [
  'no-attachments', 'no-credentials', 'no-links', 'verify-payment', 'verify-channel',
  'slow-down', 'check-headers', 'report', 'delete',
];

/** Merge user weight overrides with defaults. Invalid values are ignored. */
export function resolveWeights(overrides = {}) {
  const out = {};
  for (const [id, def] of Object.entries(INDICATORS)) {
    const v = Number(overrides?.[id]);
    out[id] = Number.isFinite(v) && v >= 0 && v <= 100 ? v : def.weight;
  }
  return out;
}

export function severityFromPoints(points) {
  if (points >= 50) return 'critical';
  if (points >= 30) return 'high';
  if (points >= 15) return 'medium';
  if (points >= 6) return 'low';
  return 'info';
}
