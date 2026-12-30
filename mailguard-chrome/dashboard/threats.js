/* Dashboard tab "Daftar Ancaman": import / manage IOC lists (txt, csv, xlsx).
   Files are parsed locally in this page; nothing is uploaded anywhere. */
import { parseIocFile, parseIocBytes, LIMITS, countEntries } from '../ioc/parser.js';
import { createIocStore } from '../ioc/store.js';
import { createIocIndex } from '../analyzer/ioc-matcher.js';
import { hashFile } from '../analyzer/hash.js';

const SAMPLE_LISTS = [
  ['sample-threat-list.txt', 'Daftar contoh (.txt, buatan)'],
  ['sample-urlhaus-style.csv', 'Contoh ekspor ala URLhaus (.csv, buatan)'],
  ['sample-threat-list.xlsx', 'Contoh buku kerja (.xlsx, buatan)'],
];

const REASONS = {
  'protected-domain': 'Domain platform besar, penyedia email, layanan email massal, atau merek terkenal (akan menandai email sah; cantumkan URL persisnya saja)',
  'public-suffix': 'Akhiran publik seperti co.uk',
  'file-name': 'Tampak seperti nama file, bukan domain',
  'private-ip': 'Alamat IP privat, khusus, atau untuk dokumentasi',
  'md5-unsupported': 'Hash MD5 (tidak bisa dicocokkan dengan lampiran; gunakan SHA-256 atau SHA-1)',
  'ipv6-unsupported': 'Alamat IPv6 (belum didukung)',
  'too-long': 'Entri terlalu panjang',
};

/* Slug galat (kode tetap Inggris) -> pesan untuk pengguna. Dipakai juga oleh dashboard.js. */
export const ERROR_TEXT = {
  forbidden: 'Tindakan ini tidak diizinkan.',
  'no-mail-tab': 'Tidak ada tab email yang terbuka. Buka email Anda lebih dulu.',
  'permission-missing': 'Izin belum diberikan. Berikan izin lalu coba lagi.',
  'bad-origin': 'Alamat situs tidak valid. Gunakan alamat https://.',
  'empty-list': 'Daftar kosong. Tidak ada yang bisa diimpor.',
  'quota-exceeded': 'Batas penyimpanan terlampaui. Hapus sebagian data lalu coba lagi.',
  'file-too-large': 'Ukuran file terlalu besar.',
  'wrong-passphrase': 'Frasa sandi salah.',
};
export const errText = (slug, fallback) => ERROR_TEXT[slug] || fallback;

const TYPE_LABEL = { domains: 'domain', urls: 'URL', ips: 'IP', sha256: 'SHA-256', sha1: 'SHA-1' };

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = document.createElement('a');
  a.download = name;
  a.href = url;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function createThreatsView({ UI, toast, rerender, send, maxMB = () => 25 }) {
  const { h } = UI;
  const store = createIocStore();
  const st = { lists: [], preview: null, busy: false, error: null, name: '', fileCheck: null };

  const card = (title, ...kids) => h('section', { class: 'db-card' }, title ? h('h2', { text: title }) : null, ...kids);
  const typeSummary = (c) => Object.entries(TYPE_LABEL).filter(([k]) => c[k]).map(([k, l]) => `${c[k].toLocaleString('id-ID')} ${l}`).join(' · ') || '—';

  async function reload() {
    try { st.lists = await store.listLists(); } catch { st.lists = []; st.error = 'Daftar tersimpan tidak bisa dibaca.'; }
  }

  async function startPreview(getResult, fileName) {
    st.busy = true; st.error = null; st.preview = null; rerender();
    try {
      const res = await getResult();
      st.preview = { ...res, fileName };
      st.name = st.name || fileName.replace(/\.[^.]+$/, '');
    } catch (e) {
      st.error = e?.code === 'encrypted' ? 'Buku kerja yang dilindungi kata sandi tidak didukung.'
        : e?.code === 'file-too-large' ? `Ukuran file terlalu besar (maksimal ${LIMITS.maxFileBytes / 1048576} MB).`
          : e?.code === 'too-large' || e?.code === 'too-many-cells' ? 'Buku kerja ini terlalu besar saat dibuka, jadi ditolak demi keamanan.'
            : e?.code === 'no-sheets' ? 'Tidak ada lembar kerja di file ini.'
              : 'File tidak bisa dibaca. Format yang didukung: .txt, .csv, .tsv, .xlsx.';
    }
    st.busy = false;
    rerender();
  }

  async function doImport() {
    const p = st.preview;
    if (!p || !p.stats.accepted) return;
    try {
      const meta = await store.saveList({ name: st.name || p.fileName, sourceFile: p.fileName, entries: p.entries });
      toast(`${meta.total.toLocaleString('id-ID')} indikator diimpor ke “${meta.name}”`);
      st.preview = null; st.name = '';
      await reload();
    } catch (e) {
      st.error = e?.message === 'quota-exceeded' ? `Impor ini melebihi batas ${LIMITS.maxTotalEntries.toLocaleString('id-ID')} indikator. Hapus atau nonaktifkan satu daftar dulu.` : 'Daftar tidak bisa disimpan.';
    }
    rerender();
  }

  function previewCard() {
    const p = st.preview;
    if (!p) return null;
    const s = p.stats;
    const rej = Object.entries(s.rejected);
    const nameInput = h('input', { type: 'text', value: st.name, maxlength: 80, 'aria-label': 'Nama daftar' });
    nameInput.addEventListener('input', () => { st.name = nameInput.value; });
    const max = LIMITS.maxEntriesPerImport.toLocaleString('id-ID');
    return card('Periksa sebelum mengimpor',
      h('p', { text: `${p.fileName} · dibaca sebagai ${s.format.toUpperCase()} · ${s.tokens.toLocaleString('id-ID')} nilai dipindai` }),
      h('div', { class: 'db-tiles' },
        h('div', { class: 'db-tile safe' }, h('b', { text: s.accepted.toLocaleString('id-ID') }), h('span', { text: 'Akan diimpor' })),
        h('div', { class: 'db-tile' }, h('b', { text: s.duplicates.toLocaleString('id-ID') }), h('span', { text: 'Duplikat' })),
        h('div', { class: 'db-tile susp' }, h('b', { text: s.invalid.toLocaleString('id-ID') }), h('span', { text: 'Tidak dikenali' })),
        h('div', { class: 'db-tile phish' }, h('b', { text: rej.reduce((n, [, v]) => n + v, 0).toLocaleString('id-ID') }), h('span', { text: 'Ditolak (keamanan)' }))),
      h('p', { class: 'mg-note', text: `Rincian: ${typeSummary(s.byType)}` }),
      s.truncated ? h('p', { class: 'pp-msg err', text: `File ini berisi lebih dari ${max} indikator. Hanya ${max} indikator pertama yang akan diimpor.` }) : null,
      s.warnings.includes('no-ioc-column') ? h('p', { class: 'pp-msg err', text: 'File ini punya baris judul, tetapi tidak ada kolom indikator yang dikenal (url, domain, ip, sha256, …). Tidak ada yang diimpor.' }) : null,
      rej.length ? h('div', null, h('h3', { text: 'Ditolak oleh pengaman' }), h('ul', { class: 'mg-recs' }, ...rej.map(([k, v]) => h('li', { text: `${v.toLocaleString('id-ID')} × ${REASONS[k] || k}` })))) : null,
      s.invalidSamples.length ? h('p', { class: 'mg-muted', text: `Contoh yang tidak dikenali: ${s.invalidSamples.map((x) => `“${x}”`).join(', ')}` }) : null,
      h('label', { class: 'db-field' }, h('span', { text: 'Nama daftar' }), nameInput),
      h('div', { class: 'db-bar' },
        h('button', { class: 'mg-btn primary', type: 'button', disabled: !s.accepted || null, text: `Impor ${s.accepted.toLocaleString('id-ID')} indikator`, onclick: doImport }),
        h('button', { class: 'mg-btn ghost', type: 'button', text: 'Batal', onclick: () => { st.preview = null; st.name = ''; rerender(); } })));
  }

  function importCard() {
    const file = h('input', { type: 'file', accept: '.txt,.csv,.tsv,.xlsx,text/plain,text/csv', 'aria-label': 'Pilih file daftar ancaman' });
    file.addEventListener('change', () => {
      const f = file.files?.[0];
      if (f) { st.name = ''; startPreview(() => parseIocFile(f), f.name); }
    });
    const sample = h('select', { 'aria-label': 'Muat daftar contoh buatan' }, h('option', { value: '', text: 'Coba daftar contoh…' }), ...SAMPLE_LISTS.map(([f, l]) => h('option', { value: f, text: l })));
    sample.addEventListener('change', () => {
      if (!sample.value) return;
      const name = sample.value;
      st.name = '';
      startPreview(async () => {
        const r = await fetch(chrome.runtime.getURL(`samples/ioc/${name}`));
        return parseIocBytes(new Uint8Array(await r.arrayBuffer()), name);
      }, name);
    });
    return card('Impor daftar ancaman',
      h('p', { class: 'mg-note', text: 'Unggah daftar domain, URL, alamat IP, dan hash file (SHA-256 / SHA-1) yang diketahui berbahaya, dalam format .txt, .csv/.tsv, atau .xlsx. Contohnya ekspor dari tim keamanan Anda, URLhaus, PhishTank, atau OpenPhish. Bentuk yang disamarkan (hxxp://evil[.]com) juga diterima. File hanya dibaca di komputer ini dan tidak diunggah ke mana pun.' }),
      h('p', { class: 'mg-note', text: 'Setiap pemeriksaan mencocokkan domain pengirim, tautan (termasuk tujuan pengalihan), dan hash lampiran dengan semua daftar yang aktif. Jika cocok, skor naik menjadi minimal 80 (cocok hash: 90). Domain yang Anda tandai tepercaya tidak pernah ditandai oleh daftar impor. Untuk spreadsheet: bila baris pertama berisi nama kolom (url, domain, ip, sha256, …), hanya kolom itu yang diimpor.' }),
      h('div', { class: 'db-bar' }, file, sample),
      st.busy ? h('p', { class: 'mg-muted', text: 'Membaca file…' }) : null,
      st.error ? h('p', { class: 'pp-msg err', text: st.error }) : null);
  }

  function listsCard() {
    const total = st.lists.filter((l) => l.enabled).reduce((n, l) => n + l.total, 0);
    const all = st.lists.reduce((n, l) => n + l.total, 0);
    const body = st.lists.length
      ? h('table', { class: 'db-table' },
        h('thead', null, h('tr', null, ...['Aktif', 'Daftar', 'Indikator', 'Diimpor', ''].map((t) => h('th', { text: t })))),
        h('tbody', null, ...st.lists.map((l) => {
          const cb = h('input', { type: 'checkbox', checked: l.enabled, 'aria-label': `Aktifkan ${l.name}` });
          cb.addEventListener('change', async () => { await store.setEnabled(l.id, cb.checked); await reload(); rerender(); });
          return h('tr', null,
            h('td', null, cb),
            h('td', null, l.name, l.sourceFile ? h('div', { class: 'mg-muted', text: l.sourceFile }) : null),
            h('td', null, `${l.total.toLocaleString('id-ID')}`, h('div', { class: 'mg-muted', text: typeSummary(l.counts) })),
            h('td', { text: UI.fmtTime(l.addedAt) }),
            h('td', null, h('div', { class: 'db-bar' },
              h('button', { class: 'mg-btn sm', type: 'button', text: 'Ganti nama', onclick: async () => { const n = prompt('Nama daftar', l.name); if (n && n.trim()) { await store.rename(l.id, n); await reload(); rerender(); } } }),
              h('button', { class: 'mg-btn sm', type: 'button', text: 'Ekspor', onclick: async () => {
                const d = await store.getData(l.id);
                if (!d) return;
                const lines = [`# Ekspor MailGuard: ${l.name}`, ...d.domains, ...d.urls.map((u) => `hxxp://${u}`), ...d.ips, ...d.sha256, ...d.sha1];
                download(`${l.name.replace(/[^\w.-]+/g, '_')}.txt`, `${lines.join('\n')}\n`);
              } }),
              h('button', { class: 'mg-btn sm danger', type: 'button', text: 'Hapus', onclick: async () => { if (!confirm(`Hapus “${l.name}” (${l.total.toLocaleString('id-ID')} indikator)?`)) return; await store.deleteList(l.id); await reload(); rerender(); toast('Daftar dihapus'); } }))));
        })))
      : h('p', { class: 'mg-muted', text: 'Belum ada daftar yang diimpor. Tanpa daftar, MailGuard tetap menjalankan semua pemeriksaan lokal.' });
    return card('Daftar ancaman Anda',
      h('p', { class: 'mg-note', text: `${total.toLocaleString('id-ID')} indikator aktif · ${all.toLocaleString('id-ID')} tersimpan dari maksimal ${LIMITS.maxTotalEntries.toLocaleString('id-ID')}. Daftar hanya disimpan di profil browser ini.` }),
      body,
      st.lists.length ? h('div', { class: 'db-bar', style: { 'margin-top': '10px' } }, h('button', { class: 'mg-btn danger', type: 'button', text: 'Hapus semua daftar', onclick: async () => { if (!confirm('Hapus SEMUA daftar ancaman yang sudah diimpor?')) return; await store.clearAll(); await reload(); rerender(); toast('Semua daftar dihapus'); } })) : null);
  }

  async function checkFile(f) {
    st.fileCheck = { name: f.name, busy: true };
    rerender();
    try {
      const { sha256, sha1, size } = await hashFile(f, { maxBytes: maxMB() * 1048576 });
      const lists = await store.loadEnabled();
      const m = createIocIndex(lists).matchHash({ sha256, sha1 });
      let vt = null;
      if (send) { try { vt = await send({ type: 'MG_HASH_LOOKUP', sha256 }); } catch { vt = null; } }
      st.fileCheck = { name: f.name, size, sha256, sha1, ioc: m ? m.list : null, vt };
    } catch (e) {
      st.fileCheck = { name: f.name, error: e?.code === 'too-large' ? `Ukuran file melebihi batas hash ${maxMB()} MB.` : 'File tidak bisa dibaca.' };
    }
    rerender();
  }

  function fileCard() {
    const c = st.fileCheck;
    const input = h('input', { type: 'file', 'aria-label': 'Pilih file untuk dihitung hash-nya' });
    input.addEventListener('change', () => { const f = input.files?.[0]; if (f) checkFile(f); });
    let result = null;
    if (c?.busy) result = h('p', { class: 'mg-muted', text: 'Menghitung hash…' });
    else if (c?.error) result = h('p', { class: 'pp-msg err', text: c.error });
    else if (c) {
      const vt = c.vt?.ok ? c.vt : null;
      result = h('div', null,
        h('div', { class: 'mg-muted' }, 'SHA-256: ', h('code', { text: c.sha256 })),
        h('div', { class: 'mg-muted' }, 'SHA-1: ', h('code', { text: c.sha1 })),
        c.ioc ? h('p', { class: 'pp-msg err', text: `COCOK dengan daftar ancaman Anda “${c.ioc}”: file ini diketahui berbahaya. Jangan dibuka.` }) : h('p', { class: 'mg-muted', text: 'Tidak ada di daftar aktif Anda. Itu bukan bukti bahwa file ini aman.' }),
        vt?.result && !vt.result.notFound ? h('p', { class: vt.result.malicious > 0 ? 'pp-msg err' : 'mg-muted', text: `VirusTotal: ${vt.result.malicious} berbahaya / ${vt.result.suspicious} mencurigakan dari ${vt.result.total} mesin pemindai.` })
          : vt?.result?.notFound ? h('p', { class: 'mg-muted', text: 'VirusTotal tidak punya laporan untuk hash ini (file tidak dikenal, bukan bukti aman).' })
            : vt?.status ? h('p', { class: 'mg-muted', text: `VirusTotal: ${vt.status.message || vt.status.status}` }) : null);
    }
    return card('Periksa file (hash)',
      h('p', { class: 'mg-note', text: 'Pilih file dari komputer Anda, misalnya lampiran yang sudah Anda simpan. Hash dihitung di memori komputer ini; file tidak dibuka, tidak dijalankan, dan tidak diunggah. Hanya jika Anda mengaktifkan pengecekan file VirusTotal di Pengaturan, SHA-256 (bukan filenya) yang dicek.' }),
      h('div', { class: 'db-bar' }, input), result);
  }

  return {
    reload,
    render() {
      return [importCard(), previewCard(), listsCard(), fileCard()].filter(Boolean);
    },
    store,
    countEntries,
  };
}
