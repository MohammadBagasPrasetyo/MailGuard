/* MailGuard dashboard: overview, history, raw-email analysis and settings.
   Analysis runs in the service worker; this page only renders and edits settings.
   Secrets (API keys) are only ever sent TO the service worker, never read back. */
import { INDICATORS } from '../analyzer/config.js';
import { parseEml, emlToPayload } from '../analyzer/eml-parser.js';
import { hashEmlAttachments } from '../analyzer/hash.js';
import { PROVIDER_MODULES, CONSENT_VERSION } from '../threat-intelligence/index.js';
import { createThreatsView, errText } from './threats.js';

const UI = globalThis.MailGuardUI;
const Dom = globalThis.MailGuardDom;
const { h } = UI;
const view = document.getElementById('view');
const tabsEl = document.getElementById('tabs');
const toastEl = document.getElementById('toast');

const TABS = [['overview', 'Ringkasan'], ['history', 'Riwayat'], ['analyze', 'Analisis Email'], ['threats', 'Daftar Ancaman'], ['settings', 'Pengaturan']];
const SAMPLES = [
  ['01-normal-internal.eml', 'Email internal biasa'],
  ['02-credential-phishing.eml', 'Phishing pencuri data login'],
  ['03-display-name-spoof.eml', 'Pemalsuan nama pengirim'],
  ['04-shortener-link.eml', 'Tautan mencurigakan + pemendek tautan'],
  ['05-punycode-homograph.eml', 'Domain punycode / homograf'],
  ['06-malicious-attachment.eml', 'Lampiran berbahaya (hanya metadata)'],
  ['07-auth-failure.eml', 'Gagal SPF / DKIM / DMARC'],
  ['08-legit-security-notice.eml', 'Email sah yang memuat kata-kata mirip phishing'],
  ['09-legit-newsletter.eml', 'Buletin (uji salah deteksi)'],
  ['10-indonesian-bank-phishing.eml', 'Phishing bank Indonesia (umpan BI/BCA)'],
];

const send = (msg) => chrome.runtime.sendMessage(msg);
let state = null;
let tab = (location.hash || '#overview').slice(1);
if (!TABS.some(([id]) => id === tab)) tab = 'overview';
let histFilter = { level: 'all', q: '' };
let analyzed = null;
let analyzing = false;
let rawText = '';

function toast(text, err = false) {
  toastEl.textContent = text;
  toastEl.className = `show${err ? ' err' : ''}`;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { toastEl.className = ''; }, 3200);
}

const threats = createThreatsView({ UI, toast: (...a) => toast(...a), rerender: () => render(), send: (m) => send(m), maxMB: () => state?.settings?.hashing?.maxMB || 25 });

async function refresh() {
  await threats.reload();
  const s = await send({ type: 'MG_GET_STATE', tabId: null });
  if (!s?.ok) { toast('Layanan latar belakang tidak merespons.', true); return; }
  state = s;
  render();
}

async function patchSettings(patch, msg = 'Tersimpan') {
  const res = await send({ type: 'MG_SET_SETTINGS', patch });
  if (res?.ok) { state.settings = res.settings; toast(msg); } else toast(errText(res?.error, 'Pengaturan tidak bisa disimpan.'), true);
  return res;
}

/* ----------------------------- shell ----------------------------- */

function renderTabs() {
  tabsEl.replaceChildren(...TABS.map(([id, label]) => h('button', {
    type: 'button', role: 'tab', 'aria-selected': String(id === tab),
    onclick: () => { tab = id; location.hash = id; render(); },
    text: label,
  })));
}

function render() {
  renderTabs();
  if (!state) return;
  const fn = { overview: renderOverview, history: renderHistory, analyze: renderAnalyze, threats: () => threats.render(), settings: renderSettings }[tab];
  view.replaceChildren(...fn());
}

const lvlChip = (level) => UI.chip(UI.levelInfo(level).name, UI.levelClass(level));
const card = (title, ...kids) => h('section', { class: 'db-card' }, title ? h('h2', { text: title }) : null, ...kids);
const goTab = (id) => { tab = id; location.hash = id; render(); };

/* ----------------------------- overview ----------------------------- */

function historyTable(rows, { limit = 0 } = {}) {
  const list = limit ? rows.slice(0, limit) : rows;
  if (!list.length) return h('p', { class: 'mg-muted', text: state.settings.privacy.historyDetail === 'off' ? 'Riwayat dimatikan di Pengaturan → Privasi & data.' : 'Belum ada email yang dianalisis.' });
  return h('table', { class: 'db-table' },
    h('thead', null, h('tr', null, ...['Waktu', 'Risiko', 'Pengirim', 'Temuan utama', 'Tautan / lampiran'].map((t) => h('th', { text: t })))),
    h('tbody', null, ...list.map((r) => h('tr', null,
      h('td', { text: UI.fmtTime(r.ts) }),
      h('td', null, h('span', { class: 'db-score', text: String(r.score) }), ' ', lvlChip(r.level)),
      h('td', null, r.senderEmail || r.senderDomain || '—', r.subject ? h('div', { class: 'mg-muted', text: r.subject }) : null),
      h('td', null, r.findings.length ? h('div', { class: 'mg-chips' }, ...r.findings.map((f) => UI.chip(f.title, UI.sevClass(f.severity)))) : h('span', { class: 'mg-muted', text: 'Tidak ada temuan penting' })),
      h('td', { text: `${r.urlCount} / ${r.attachmentCount}${r.intel ? ' · intelijen' : ''}` })))));
}

/** Kartu status besar di atas Ringkasan: satu kalimat yang bisa dipahami pemula. */
function statusCard() {
  const st = state.stats;
  let cls = 'low'; let glyph = '✓'; let title; let sub;
  if (!st.total) {
    cls = 'info'; glyph = '?';
    title = 'Belum ada email yang diperiksa';
    sub = 'Buka email di webmail Anda. MailGuard akan memeriksanya dan menampilkan hasilnya di sini.';
  } else if (st.phishing > 0) {
    cls = 'high'; glyph = UI.levelInfo('HIGH').glyph;
    title = `${st.phishing.toLocaleString('id-ID')} email berbahaya ditemukan`;
    sub = `Ditambah ${st.suspicious.toLocaleString('id-ID')} email mencurigakan. Buka Riwayat untuk melihat rinciannya.`;
  } else if (st.suspicious > 0) {
    cls = 'moderate'; glyph = UI.levelInfo('MODERATE').glyph;
    title = `${st.suspicious.toLocaleString('id-ID')} email mencurigakan ditemukan`;
    sub = 'Periksa pengirim dan tautannya sebelum Anda bertindak. Buka Riwayat untuk melihat rinciannya.';
  } else {
    title = 'Anda terlindungi';
    sub = `Dari ${st.total.toLocaleString('id-ID')} email yang diperiksa, tidak ada ancaman ditemukan. Tetap waspada: hasil ini bukan jaminan aman.`;
  }
  return h('section', { class: `db-status mg-verdict mg-lv-${cls}`, 'aria-live': 'polite' },
    h('div', { class: 'mg-verdict-top' },
      h('span', { class: 'mg-verdict-glyph', 'aria-hidden': 'true', text: glyph }),
      h('div', { class: 'mg-verdict-name' }, h('span', { class: 'mg-verdict-kicker', text: 'STATUS PERLINDUNGAN' }), h('span', { class: 'mg-verdict-level', text: title }))),
    h('p', { class: 'mg-verdict-sub', text: sub }),
    state.settings.autoScan ? null : h('p', { class: 'mg-verdict-sub' }, 'Pemeriksaan otomatis sedang mati. ',
      h('button', { class: 'mg-btn sm', type: 'button', text: 'Buka Pengaturan', onclick: () => goTab('settings') })));
}

/** Panduan 3 langkah untuk pengguna baru. */
function guideCard() {
  const step = (n, title, text) => h('li', { class: 'db-step' },
    h('span', { class: 'db-step-num', 'aria-hidden': 'true', text: String(n) }),
    h('div', null, h('b', { text: title }), h('span', { class: 'mg-muted', text: ` ${text}` })));
  return card('Cara memakai MailGuard',
    h('ol', { class: 'db-steps' },
      step(1, 'Buka email.', 'Buka email di Gmail, Outlook, Yahoo, atau Zoho. MailGuard memeriksanya otomatis.'),
      step(2, 'Lihat warnanya.', `Hijau = ${UI.levelInfo('LOW').name}, kuning = ${UI.levelInfo('MODERATE').name}, oranye = ${UI.levelInfo('HIGH').name}, merah = ${UI.levelInfo('CRITICAL').name}.`),
      step(3, 'Ikuti sarannya.', 'Baca bagian “Yang sebaiknya Anda lakukan” pada laporan, lalu bertindaklah sesuai saran itu.')),
    h('p', { class: 'mg-note', text: 'Ingin mencoba tanpa membuka email asli? Gunakan tab Analisis Email dan pilih salah satu contoh.' }));
}

function renderOverview() {
  const st = state.stats;
  const tile = (cls, n, label) => h('div', { class: `db-tile ${cls}` }, h('b', { text: String(n) }), h('span', { text: label }));
  const last = state.lastScan;
  const L = (k) => UI.levelInfo(k).name;
  return [
    statusCard(),
    guideCard(),
    card('Ringkasan ancaman',
      h('div', { class: 'db-tiles' },
        tile('', st.total, 'Email diperiksa'), tile('safe', st.safe, 'Aman'), tile('susp', st.suspicious, 'Mencurigakan'),
        tile('phish', st.phishing, 'Phishing'), tile('crit', st.critical, 'Kritis')),
      h('p', { class: 'mg-note', text: `Hitungan sejak ${new Date(st.since).toLocaleDateString('id-ID')} · disimpan hanya di perangkat ini. Aman = ${L('LOW')}, Mencurigakan = ${L('MODERATE')}, Phishing = ${L('HIGH')} atau ${L('CRITICAL')}.` })),
    card('Pemeriksaan terakhir', last
      ? h('div', { class: 'db-bar' }, h('span', { class: 'db-score', text: `${last.score}/100` }), lvlChip(last.level), h('span', { class: 'mg-muted', text: `${UI.fmtTime(last.ts)}${last.senderDomain ? ` · ${last.senderDomain}` : ''}` }))
      : h('p', { class: 'mg-muted', text: 'Belum ada email yang dianalisis. Buka email di webmail Anda (Gmail, Outlook, Yahoo, Zoho ...), atau gunakan tab “Analisis Email”.' })),
    card('Email terbaru', historyTable(state.history, { limit: 8 })),
    state.report ? card('Laporan lengkap terbaru', UI.renderReport(state.report, { onCopy: copyText, onTrace: (i) => send({ type: 'MG_TRACE_REDIRECT', reportId: state.report.id, index: i }) })) : null,
  ].filter(Boolean);
}

function copyText(text) {
  navigator.clipboard?.writeText(text).then(() => toast('Laporan disalin'), () => toast('Gagal menyalin', true));
}

/* ----------------------------- history ----------------------------- */

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.download = name;
  a.href = url;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function renderHistory() {
  const q = histFilter.q.toLowerCase();
  const rows = state.history.filter((r) => (histFilter.level === 'all' || r.level === histFilter.level)
    && (!q || [r.senderEmail, r.senderDomain, r.subject, ...r.findings.map((f) => f.title)].filter(Boolean).join(' ').toLowerCase().includes(q)));
  const table = h('div', null, historyTable(rows));
  const search = h('input', { type: 'text', class: 'grow', placeholder: 'Cari pengirim, subjek, atau temuan…', value: histFilter.q, 'aria-label': 'Cari di riwayat' });
  search.addEventListener('input', () => { histFilter.q = search.value; table.replaceChildren(historyTable(state.history.filter((r) => (histFilter.level === 'all' || r.level === histFilter.level) && (!search.value || [r.senderEmail, r.senderDomain, r.subject, ...r.findings.map((f) => f.title)].filter(Boolean).join(' ').toLowerCase().includes(search.value.toLowerCase()))))); });
  const sel = h('select', { 'aria-label': 'Saring menurut tingkat risiko' }, ...['all', 'LOW', 'MODERATE', 'HIGH', 'CRITICAL'].map((l) => h('option', { value: l, selected: l === histFilter.level, text: l === 'all' ? 'Semua tingkat' : UI.levelInfo(l).name })));
  sel.addEventListener('change', () => { histFilter.level = sel.value; render(); });
  return [card(`Riwayat (${rows.length})`,
    h('div', { class: 'db-bar' }, search, sel,
      h('button', { class: 'mg-btn', type: 'button', text: 'Ekspor JSON', onclick: async () => { const r = await send({ type: 'MG_EXPORT' }); if (r?.ok) download('mailguard-export.json', JSON.stringify(r.data, null, 2), 'application/json'); } }),
      h('button', { class: 'mg-btn danger', type: 'button', text: 'Hapus riwayat', onclick: async () => { if (!confirm('Hapus semua riwayat yang tersimpan? Hitungan ringkasan tetap disimpan.')) return; await send({ type: 'MG_CLEAR_HISTORY' }); await refresh(); toast('Riwayat dihapus'); } })),
    table,
    h('p', { class: 'mg-note', text: 'Riwayat tidak pernah berisi isi email atau URL lengkap. Data pengirim dan subjek yang disimpan bergantung pada Pengaturan → Privasi & data.' }))];
}

/* ----------------------------- analyze raw email ----------------------------- */

async function runRaw(text) {
  if (!text.trim()) { toast('Tempel atau muat email terlebih dahulu.', true); return; }
  analyzing = true; render();
  try {
    const parsed = parseEml(text, { keepData: true });
    await hashEmlAttachments(parsed.attachments, { maxBytes: (state?.settings?.hashing?.maxMB || 25) * 1048576 });
    const features = parsed.html ? Dom.extractFromHtml(parsed.html) : null;
    const payload = emlToPayload(parsed, features, 'pasted-eml');
    const res = await send({ type: 'MG_ANALYZE', payload, trigger: 'manual-paste' });
    if (res?.ok) { analyzed = res.report; await refresh(); } else toast(errText(res?.error, 'Analisis gagal.'), true);
  } catch { toast('Pesan tersebut tidak bisa dibaca.', true); }
  analyzing = false;
  render();
}

function renderAnalyze() {
  const ta = h('textarea', { class: 'db-raw', placeholder: 'Tempel sumber email lengkap (header + isi), misalnya Gmail → Tampilkan asli → Salin ke papan klip.', 'aria-label': 'Sumber email mentah', spellcheck: 'false' });
  ta.value = rawText;
  ta.addEventListener('input', () => { rawText = ta.value; });
  const file = h('input', { type: 'file', accept: '.eml,.txt,message/rfc822', 'aria-label': 'Muat file .eml' });
  file.addEventListener('change', async () => {
    const f = file.files?.[0];
    if (!f) return;
    if (f.size > 8 * 1024 * 1024) { toast(errText('file-too-large', 'Ukuran file terlalu besar.').replace(/\.$/, ' (maksimal 8 MB).'), true); return; }
    rawText = await f.text(); ta.value = rawText; toast(`${f.name} dimuat`);
  });
  const sample = h('select', { 'aria-label': 'Muat contoh' }, h('option', { value: '', text: 'Muat contoh buatan…' }), ...SAMPLES.map(([f, l]) => h('option', { value: f, text: l })));
  sample.addEventListener('change', async () => {
    if (!sample.value) return;
    try { const r = await fetch(chrome.runtime.getURL(`samples/${sample.value}`)); rawText = await r.text(); ta.value = rawText; } catch { toast('Contoh tidak bisa dimuat', true); }
  });
  return [
    card('Analisis email mentah',
      h('p', { class: 'mg-note', text: 'Email dibaca di halaman ini saja. Lampiran dibuka di memori hanya untuk menghitung hash SHA-256 / SHA-1; tidak pernah dibuka, disimpan, atau dijalankan. Tautan tidak pernah diikuti. Tidak ada data yang dikirim ke luar, kecuali Anda mengaktifkan intelijen ancaman.' }),
      h('div', { class: 'db-bar' }, file, sample),
      ta,
      h('div', { class: 'db-bar', style: { 'margin-top': '10px' } },
        h('button', { class: 'mg-btn primary', type: 'button', disabled: analyzing || null, text: analyzing ? 'Menganalisis…' : 'Analisis', onclick: () => runRaw(rawText) }),
        h('button', { class: 'mg-btn ghost', type: 'button', text: 'Bersihkan', onclick: () => { rawText = ''; analyzed = null; render(); } }))),
    analyzed ? card('Hasil', UI.renderReport(analyzed, { onCopy: copyText, onTrace: (i) => send({ type: 'MG_TRACE_REDIRECT', reportId: analyzed.id, index: i }) })) : null,
  ].filter(Boolean);
}

/* ----------------------------- settings ----------------------------- */

function toggle(label, checked, onChange, help) {
  const id = `c${Math.random().toString(36).slice(2, 9)}`;
  const cb = h('input', { type: 'checkbox', id, checked });
  cb.addEventListener('change', () => onChange(cb.checked, cb));
  return h('div', { class: 'db-row' }, cb, h('label', { for: id, text: label }), help ? h('div', { class: 'help', text: help }) : null);
}

function field(label, control, help) {
  return h('label', { class: 'db-field' }, h('span', { text: label }), control, help ? h('span', { class: 'mg-muted', text: help }) : null);
}

function select(options, value, onChange) {
  const s = h('select', null, ...options.map(([v, l]) => h('option', { value: v, selected: v === value, text: l })));
  s.addEventListener('change', () => onChange(s.value));
  return s;
}

function listEditor(label, key, help) {
  const ta = h('textarea', { rows: 4, spellcheck: 'false', placeholder: 'satu domain per baris' });
  ta.value = state.settings[key].join('\n');
  const save = h('button', { class: 'mg-btn sm', type: 'button', text: 'Simpan daftar', onclick: async () => { const r = await patchSettings({ [key]: ta.value }); if (r?.ok) { ta.value = r.settings[key].join('\n'); } } });
  return h('div', { class: 'db-field' }, h('span', { text: label }), ta, h('span', { class: 'mg-muted', text: help }), h('div', null, save));
}

function consentBlock(ti) {
  const given = ti.consentVersion >= CONSENT_VERSION;
  const cb = h('input', { type: 'checkbox', id: 'consent', checked: given });
  cb.addEventListener('change', async () => {
    const patch = cb.checked
      ? { threatIntel: { consentVersion: CONSENT_VERSION, consentAt: Date.now() } }
      : { threatIntel: { consentVersion: 0, consentAt: 0, enabled: false } };
    await patchSettings(patch, cb.checked ? 'Persetujuan dicatat' : 'Persetujuan dicabut - intelijen ancaman dinonaktifkan');
    render();
  });
  return h('div', { class: 'db-consent' },
    h('p', null, h('b', { text: 'Data yang dibagikan jika Anda setuju' })),
    h('ul', { class: 'mg-recs' },
      h('li', { text: 'Hanya URL dan domain dari email (serta domain/IP pengirim untuk penyedia yang Anda aktifkan). Isi email, subjek, penerima, dan lampiran tidak pernah dikirim.' }),
      h('li', { text: 'URL yang dibagikan mengikuti pengaturan “Detail URL” di bawah (bawaan: tanpa query string dan fragmen).' }),
      h('li', { text: 'Setiap penyedia yang Anda aktifkan menerima permintaan langsung dari browser Anda, sesuai syarat dan kebijakan privasinya sendiri. Layanan email dan host privat tidak pernah dikirim.' }),
      h('li', { text: 'Kunci API dienkripsi di perangkat ini dan hanya dipakai untuk penyedia pemiliknya.' })),
    h('div', { class: 'db-row' }, cb, h('label', { for: 'consent', text: 'Saya paham dan setuju dengan pengecekan ini' }),
      given ? h('span', { class: 'mg-muted', text: `dicatat ${new Date(ti.consentAt).toLocaleDateString('id-ID')}` }) : null));
}

function vaultBlock() {
  const v = state.vault;
  const pass = h('input', { type: 'password', autocomplete: 'off', placeholder: 'Frasa sandi', 'aria-label': 'Frasa sandi brankas' });
  const act = async (type, okMsg) => {
    const r = await send({ type, passphrase: pass.value });
    pass.value = '';
    if (r?.ok) { state.vault = r.vault; toast(okMsg); render(); } else toast(errText(r?.error, 'Tindakan brankas gagal.'), true);
  };
  const lines = [h('p', { class: 'mg-note', text: v.mode === 'passphrase'
    ? `Kunci dienkripsi dengan frasa sandi Anda (PBKDF2 + AES-GCM). Brankas ${v.locked ? 'TERKUNCI - buka kuncinya untuk memakai kunci API' : 'terbuka selama sesi browser ini'}.`
    : 'Kunci dienkripsi dengan AES-GCM memakai kunci yang tidak bisa diekspor, tersimpan di profil browser ini. Tambahkan frasa sandi untuk perlindungan lebih kuat dari akses lokal.' })];
  if (v.mode !== 'passphrase') {
    lines.push(h('div', { class: 'db-bar' }, pass, h('button', { class: 'mg-btn', type: 'button', text: 'Lindungi brankas dengan frasa sandi', onclick: () => (pass.value.length >= 8 ? act('MG_VAULT_ENABLE_PASSPHRASE', 'Frasa sandi dipasang') : toast('Gunakan minimal 8 karakter.', true)) })));
  } else {
    lines.push(h('div', { class: 'db-bar' }, pass,
      v.locked ? h('button', { class: 'mg-btn primary', type: 'button', text: 'Buka kunci', onclick: () => act('MG_VAULT_UNLOCK', 'Brankas terbuka') })
        : h('button', { class: 'mg-btn', type: 'button', text: 'Kunci sekarang', onclick: () => act('MG_VAULT_LOCK', 'Brankas terkunci') }),
      h('button', { class: 'mg-btn ghost', type: 'button', text: 'Hapus frasa sandi', onclick: () => act('MG_VAULT_DISABLE_PASSPHRASE', 'Frasa sandi dihapus') })));
  }
  return h('div', null, ...lines);
}

function providerCard(id) {
  const mod = PROVIDER_MODULES[id];
  const ti = state.settings.threatIntel;
  const stored = state.vault.stored.includes(id);
  const on = ti.providers[id];
  const key = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: stored ? '•••••••• (tersimpan - tempel untuk mengganti)' : 'Kunci API', 'aria-label': `Kunci API ${mod.label}` });
  const chips = h('div', { class: 'mg-chips' });
  const setOn = (checked, cb) => {
    // permission request must start inside the user gesture
    if (checked) {
      chrome.permissions.request({ origins: mod.origins }).then(async (granted) => {
        if (!granted) { cb.checked = false; toast('Izin ditolak - penyedia tetap nonaktif.', true); return; }
        await patchSettings({ threatIntel: { providers: { [id]: true } } });
        render();
      });
    } else {
      patchSettings({ threatIntel: { providers: { [id]: false } } }).then(render);
      chrome.permissions.remove({ origins: mod.origins }).catch(() => {});
    }
  };
  const body = [h('div', { class: 'db-row' }, ...(() => {
    const cb = h('input', { type: 'checkbox', id: `p-${id}`, checked: on });
    cb.addEventListener('change', () => setOn(cb.checked, cb));
    return [cb, h('label', { for: `p-${id}`, text: 'Aktif' })];
  })())];
  if (mod.needsKey) {
    body.push(h('div', { class: 'db-bar' }, key,
      h('button', { class: 'mg-btn sm', type: 'button', text: 'Simpan kunci', onclick: async () => {
        if (!key.value.trim()) return toast('Masukkan kunci terlebih dahulu.', true);
        const r = await send({ type: 'MG_SET_SECRET', provider: id, value: key.value.trim() });
        key.value = '';
        if (r?.ok) { state.vault = r.vault; toast('Kunci tersimpan (terenkripsi)'); render(); } else toast(errText(r?.error, 'Kunci tidak bisa disimpan (brankas terkunci?)'), true);
      } }),
      stored ? h('button', { class: 'mg-btn sm danger', type: 'button', text: 'Hapus kunci', onclick: async () => { const r = await send({ type: 'MG_DELETE_SECRET', provider: id }); if (r?.ok) { state.vault = r.vault; render(); toast('Kunci dihapus'); } } }) : null));
  }
  body.push(h('div', { class: 'db-bar' },
    h('button', { class: 'mg-btn sm', type: 'button', text: 'Uji koneksi', onclick: async (e) => {
      const btn = e.currentTarget; btn.disabled = true;
      const r = await send({ type: 'MG_TEST_PROVIDER', provider: id });
      btn.disabled = false;
      const res = r?.result;
      chips.replaceChildren(UI.chip(res?.ok ? 'Berhasil' : 'Gagal', res?.ok ? 'low' : 'high'), h('span', { class: 'mg-muted', text: res?.message || errText(res?.error, res?.error || '') }));
    } }), chips));
  return h('div', { class: 'db-prov' },
    h('h3', null, mod.label, UI.chip(mod.needsKey ? 'Kunci API' : 'tanpa kunci', 'info'), stored ? UI.chip('kunci tersimpan', 'low') : null), ...body);
}

function weightsTable() {
  const s = state.settings;
  const rows = Object.entries(INDICATORS).sort((a, b) => a[1].category.localeCompare(b[1].category) || b[1].weight - a[1].weight);
  const inputs = new Map();
  const disabled = new Set(s.disabledIndicators);
  const tbody = h('tbody', null, ...rows.map(([id, def]) => {
    const w = h('input', { type: 'number', min: 0, max: 100, step: 0.5, value: s.weights[id] ?? def.weight, 'aria-label': `Bobot untuk ${def.title}` });
    const en = h('input', { type: 'checkbox', checked: !disabled.has(id), 'aria-label': `Aktifkan ${def.title}` });
    inputs.set(id, { w, en, def });
    return h('tr', null, h('td', null, en), h('td', { text: UI.CATEGORY_ID[def.category] || def.category }), h('td', null, def.title, h('div', { class: 'mg-muted', text: id })), h('td', null, w, h('span', { class: 'mg-muted', text: ` (bawaan ${def.weight})` })));
  }));
  const save = () => {
    const weights = {}; const off = [];
    for (const [id, { w, en, def }] of inputs) {
      const n = Number(w.value);
      if (Number.isFinite(n) && n !== def.weight) weights[id] = n;
      if (!en.checked) off.push(id);
    }
    return patchSettings({ weights, disabledIndicators: off }, 'Bobot tersimpan').then(render);
  };
  return h('div', null,
    h('p', { class: 'mg-note', text: 'Bobot adalah sumbangan risiko dasar sebuah indikator pada tingkat keyakinan penuh (0-100). Indikator digabung dengan model noisy-OR, jadi bobot tidak sekadar dijumlahkan. Perubahan berlaku pada analisis berikutnya.' }),
    h('div', { class: 'db-weights' }, h('table', { class: 'db-table' }, h('thead', null, h('tr', null, ...['Aktif', 'Kategori', 'Indikator', 'Bobot'].map((t) => h('th', { text: t })))), tbody)),
    h('div', { class: 'db-bar', style: { 'margin-top': '10px' } },
      h('button', { class: 'mg-btn primary', type: 'button', text: 'Simpan bobot', onclick: save }),
      h('button', { class: 'mg-btn ghost', type: 'button', text: 'Pulihkan bawaan', onclick: () => patchSettings({ weights: {}, disabledIndicators: [] }, 'Bawaan dipulihkan').then(render) })));
}

function siteList(sites) {
  if (!sites.length) return h('p', { class: 'mg-muted', text: 'Belum ada situs tambahan yang diaktifkan.' });
  return h('ul', { class: 'db-sites' }, ...sites.map((origin) => h('li', null,
    h('code', { text: origin.replace('https://', '') }),
    h('button', { class: 'mg-btn ghost sm', type: 'button', text: 'Hapus', onclick: async () => {
      const res = await send({ type: 'MG_DISABLE_SITE', origin });
      toast(res?.ok ? 'Situs dihapus' : errText(res?.error, 'Situs tidak bisa dihapus'), !res?.ok);
      await refresh(); render();
    } }))));
}

function siteAdder() {
  const input = h('input', { type: 'text', placeholder: 'https://mail.perusahaananda.com', 'aria-label': 'Alamat webmail', spellcheck: 'false' });
  const add = async () => {
    let origin;
    try { const u = new URL(/^https?:\/\//i.test(input.value.trim()) ? input.value.trim() : `https://${input.value.trim()}`); origin = u.protocol === 'https:' ? u.origin : null; } catch { origin = null; }
    if (!origin) { toast(errText('bad-origin'), true); return; }
    const granted = await chrome.permissions.request({ origins: [`${origin}/*`] });
    if (!granted) { toast(errText('permission-missing'), true); return; }
    const res = await send({ type: 'MG_ENABLE_SITE', origin });
    toast(res?.ok ? 'Situs diaktifkan. Muat ulang tab email Anda.' : errText(res?.error, 'Situs ini tidak bisa diaktifkan.'), !res?.ok);
    await refresh(); render();
  };
  return h('div', { class: 'db-bar' }, input, h('button', { class: 'mg-btn primary', type: 'button', text: 'Aktifkan situs', onclick: add }));
}

function renderSettings() {
  const s = state.settings;
  const ti = s.threatIntel;
  const ready = ti.consentVersion >= CONSENT_VERSION;
  const L = (k) => UI.levelInfo(k).name;
  return [
    card('Pemeriksaan',
      toggle('Periksa email otomatis saat dibuka', s.autoScan, (v) => patchSettings({ autoScan: v }), 'Analisis dilakukan di perangkat ini. Anda selalu bisa memeriksa secara manual dari panel atau popup.'),
      toggle('Tampilkan panel MailGuard di halaman email', s.showPanel, (v) => patchSettings({ showPanel: v })),
      toggle('Baca header lengkap lewat “Tampilkan asli” Gmail (upaya terbaik)', s.fetchHeaders, (v) => patchSettings({ fetchHeaders: v }), 'Mengaktifkan analisis SPF/DKIM/DMARC. Ini hanya permintaan ke Gmail di situs yang sama, dan hanya bagian header yang disimpan. Tanpa ini, lapisan autentikasi akan melaporkan “tidak tersedia”.'),
      field('Sensitivitas deteksi', select([['low', 'Rendah - lebih sedikit peringatan'], ['balanced', 'Seimbang'], ['high', 'Tinggi - lebih banyak peringatan']], s.sensitivity, (v) => patchSettings({ sensitivity: v })), `Mengalikan setiap indikator (×0,8 / ×1,0 / ×1,2). Batas tingkat risiko tetap: ${L('LOW')} <20, ${L('MODERATE')} 20-39, ${L('HIGH')} 40-69, ${L('CRITICAL')} ≥70.`)),

    card('Stabilo penanda',
      h('p', { class: 'mg-note', text: `Menandai tautan berbahaya dan kalimat persis yang memicu temuan, seperti stabilo: kuning = ${L('MODERATE')}, oranye = ${L('HIGH')}, merah = ${L('CRITICAL')}. Hanya tampilan: email tidak pernah diubah, dikirim, atau dihapus, dan tautan tetap berfungsi. Penandaan kalimat memerlukan CSS Custom Highlight API (Chrome/Edge 105+, Firefox 140+); penandaan tautan berfungsi di mana saja.` }),
      toggle('Tandai tautan dan teks berbahaya', s.highlight.enabled, (v) => patchSettings({ highlight: { enabled: v } })),
      ...[['moderate', `Tandai ${L('MODERATE')} (kuning)`, 'MODERATE'], ['high', `Tandai ${L('HIGH')} (oranye)`, 'HIGH'], ['critical', `Tandai ${L('CRITICAL')} (merah)`, 'CRITICAL']].map(([lvl, label]) =>
        toggle(label, s.highlight.levels.includes(lvl), (v) => patchSettings({ highlight: { levels: ['moderate', 'high', 'critical'].filter((l) => (l === lvl ? v : s.highlight.levels.includes(l))) } }).then(render)))),

    card('Situs webmail',
      h('p', { class: 'mg-note', text: 'Sudah didukung: Gmail, Outlook / Microsoft 365 (outlook.office.com, outlook.office365.com, outlook.live.com), Yahoo Mail, Zoho Mail. Untuk situs selain Gmail, pembacaan email bersifat upaya terbaik: jika tampilan situs berubah, MailGuard akan menyatakan tidak ada email terbuka dan tidak menebak-nebak.' }),
      h('p', { class: 'mg-note', text: 'Webmail perusahaan (Roundcube, Zimbra, Outlook Web App lokal, cPanel ...) diaktifkan satu per satu: masukkan alamatnya, lalu browser Anda meminta izin hanya untuk situs itu. Hanya situs https:// yang didukung. Di Roundcube, buka pesan di tampilannya sendiri (klik dua kali); panel pratinjau adalah iframe yang tidak dimasuki MailGuard.' }),
      siteList(s.customSites),
      siteAdder()),

    card('Intelijen ancaman (opsional)',
      h('p', { class: 'mg-note', text: 'Mati secara bawaan. MailGuard berfungsi penuh tanpa internet; layanan ini hanya menambah sinyal reputasi tentang URL dan domain.' }),
      consentBlock(ti),
      toggle('Aktifkan pengecekan intelijen ancaman', ti.enabled && ready, async (v, cb) => {
        if (v && !ready) { cb.checked = false; toast('Berikan persetujuan terlebih dahulu.', true); return; }
        await patchSettings({ threatIntel: { enabled: v } }); render();
      }),
      field('Detail URL yang dibagikan ke penyedia', select([['domain-only', 'Hanya domain (paling privat)'], ['strip-query', 'Tanpa query string / fragmen (bawaan)'], ['full', 'URL lengkap (cakupan terbaik, paling tidak privat)']], ti.urlPrivacy, (v) => patchSettings({ threatIntel: { urlPrivacy: v } }))),
      field('Maksimal URL dicek per email', (() => { const n = h('input', { type: 'number', min: 1, max: 20, value: ti.maxUrls }); n.addEventListener('change', () => patchSettings({ threatIntel: { maxUrls: Number(n.value) } })); return n; })()),
      h('h3', { text: 'Brankas kunci API' }), vaultBlock(),
      h('h3', { text: 'Penyedia' }),
      h('div', { class: 'db-grid' }, ...Object.keys(PROVIDER_MODULES).map(providerCard)),
      h('div', { class: 'db-bar', style: { 'margin-top': '10px' } }, h('button', { class: 'mg-btn ghost', type: 'button', text: 'Hapus cache intelijen ancaman', onclick: async () => { await send({ type: 'MG_CLEAR_TI_CACHE' }); toast('Cache dihapus'); } }))),

    card('Hash lampiran',
      h('p', { class: 'mg-note', text: 'Hash dihitung di memori (SHA-256 / SHA-1) lalu dicocokkan dengan daftar yang Anda impor. File tidak pernah dibuka, disimpan, atau dijalankan. Di Gmail, panel menampilkan tombol “Hitung hash lampiran”; file dibaca dari sesi Gmail Anda sendiri hanya saat Anda menekannya (atau otomatis bila Anda mengaktifkannya di bawah). Di webmail lain, lampiran tidak diambil sehingga hash tidak tersedia (Anda tetap bisa memeriksa file di tab Daftar Ancaman).' }),
      toggle('Hitung hash lampiran otomatis saat email diperiksa', s.hashing.auto, async (v) => { await patchSettings({ hashing: { auto: v } }); }, 'Mati secara bawaan: opsi ini membaca setiap lampiran dari tiap email yang dibuka ke dalam memori.'),
      toggle('Cek hash file di VirusTotal', s.hashing.vtLookup, async (v) => { await patchSettings({ hashing: { vtLookup: v } }); }, 'Memerlukan VirusTotal aktif di atas. Hanya SHA-256 yang dikirim, bukan file atau namanya. File yang tidak dikenal bukan bukti aman.'),
      field('Ukuran file maksimum untuk dihitung hash-nya (MB)', (() => { const n = h('input', { type: 'number', min: 1, max: 50, value: s.hashing.maxMB }); n.addEventListener('change', () => patchSettings({ hashing: { maxMB: Number(n.value) } })); return n; })())),

    card('Pengalihan',
      h('p', { class: 'mg-note', text: 'Selalu aktif dan offline: MailGuard membongkar tujuan pengalihan yang tersembunyi di dalam tautan (parameter, base64, percent-encoding, bersarang hingga 4 tingkat) dan menampilkan rantainya.' }),
      toggle('Tampilkan ke mana VirusTotal melihat tiap tautan berakhir', s.redirects.vtChain, async (v) => { await patchSettings({ redirects: { vtChain: v } }); }, 'Memakai laporan URL VirusTotal yang sama seperti di atas, tanpa permintaan tambahan.'),
      toggle('Izinkan “Telusuri pengalihan” pada tautan (lanjutan)', s.redirects.active, (v, cb) => {
        const perms = { permissions: ['webRequest'], origins: ['http://*/*', 'https://*/*'] };
        if (v) {
          if (!confirm('Aktifkan penelusuran pengalihan?\n\nSaat Anda menekan “Telusuri pengalihan” pada sebuah tautan, MailGuard mengirim satu permintaan ke server tautan itu (tanpa cookie, tanpa referrer) dan melaporkan setiap pengalihan. Server pengirim dapat melihat alamat IP Anda dan mengetahui bahwa tautan itu diperiksa. Permintaan ke alamat privat/internal ditolak. Chrome akan meminta izin untuk mengamati permintaan web.')) { cb.checked = false; return; }
          chrome.permissions.request(perms).then(async (granted) => {
            if (!granted) { cb.checked = false; toast('Izin ditolak - penelusuran tetap nonaktif.', true); return; }
            await patchSettings({ redirects: { active: true } }); render();
          });
        } else {
          patchSettings({ redirects: { active: false } }).then(render);
          chrome.permissions.remove(perms).catch(() => {});
        }
      }, 'Mati secara bawaan. Tidak ada permintaan yang dikirim sampai Anda menekan tombolnya pada tautan tertentu.')),

    card('Daftar domain',
      h('div', { class: 'db-grid' },
        listEditor('Domain tepercaya', 'trustedDomains', 'Dianggap pengirim / tujuan tautan yang sah (mengurangi salah deteksi). Subdomain ikut termasuk.'),
        listEditor('Domain yang dilindungi', 'protectedDomains', 'Domain milik Anda atau yang bernilai tinggi: domain tiruannya ditandai seperti merek terkenal.'),
        listEditor('Daftar blokir', 'blocklist', 'Domain atau awalan URL yang Anda anggap berbahaya: bila cocok, skor naik tajam.'))),

    card('Bobot deteksi', weightsTable()),

    card('Privasi & data',
      field('Yang disimpan di riwayat', select([['standard', 'Standar - alamat pengirim + subjek + temuan'], ['minimal', 'Minimal - hanya domain pengirim + temuan'], ['off', 'Mati - tanpa riwayat, hanya hitungan']], s.privacy.historyDetail, async (v) => { await patchSettings({ privacy: { historyDetail: v } }); await refresh(); })),
      field('Batas riwayat', (() => { const n = h('input', { type: 'number', min: 10, max: 1000, value: s.privacy.historyLimit }); n.addEventListener('change', () => patchSettings({ privacy: { historyLimit: Number(n.value) } })); return n; })()),
      h('p', { class: 'mg-note', text: 'Isi email, URL lengkap, dan kunci API tidak pernah ditulis ke riwayat. Semua data hanya disimpan di profil browser ini (tanpa sinkronisasi, tanpa telemetri).' }),
      h('div', { class: 'db-bar' },
        h('button', { class: 'mg-btn', type: 'button', text: 'Reset hitungan', onclick: async () => { await send({ type: 'MG_RESET_STATS' }); await refresh(); toast('Hitungan direset'); } }),
        h('button', { class: 'mg-btn', type: 'button', text: 'Pulihkan pengaturan bawaan', onclick: async () => { if (!confirm('Pulihkan pengaturan bawaan? Kunci API tetap disimpan.')) return; await send({ type: 'MG_RESET_SETTINGS' }); await refresh(); toast('Pengaturan dipulihkan'); } }),
        h('button', { class: 'mg-btn danger', type: 'button', text: 'Hapus SEMUA data MailGuard', onclick: async () => { if (!confirm('Hapus riwayat, hitungan, cache, pengaturan, dan kunci API yang tersimpan?')) return; await send({ type: 'MG_RESET_ALL' }); await refresh(); toast('Semua data dihapus'); } }))),
  ];
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type !== 'MG_REPORT_UPDATED' || !msg.report) return;
  if (analyzed && analyzed.id === msg.report.id) { analyzed = msg.report; if (tab === 'analyze') render(); }
});
window.addEventListener('hashchange', () => { const t = location.hash.slice(1); if (TABS.some(([id]) => id === t)) { tab = t; render(); } });

refresh();
