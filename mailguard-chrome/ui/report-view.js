/**
 * MailGuardUI - DOM builders + report renderer shared by the in-page panel, the
 * popup and the dashboard (all text in Indonesian).
 *
 * Layout principle (progressive disclosure): VERDICT first (what is it, what to
 * do), then the top reasons, then everything else collapsed. Rendering is
 * synchronous and has no entrance animation, so the verdict is on screen the
 * moment the analysis returns.
 *
 * XSS defence: every piece of email-derived text is inserted with
 * textContent / createTextNode. There is NO innerHTML anywhere, attributes
 * are whitelisted (no href/src/style/on*), and URLs are rendered as inert,
 * defanged text - never as links.
 */
(function (root) {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const SVG_TAGS = new Set(['svg', 'circle', 'path', 'g', 'rect', 'line', 'polygon', 'text']);
  const BLOCKED_ATTR = /^(?:on|href|src|srcdoc|xlink|formaction|action|style|srcset|data-?uri)/i;

  /** Safe element factory. props: class, text, dataset, style(object -> CSSOM), on<event> handlers, other whitelisted attributes. */
  function h(tag, props, ...children) {
    const el = SVG_TAGS.has(tag) ? document.createElementNS(SVG_NS, tag) : document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') el.setAttribute('class', v);
      else if (k === 'text') el.textContent = String(v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'style' && typeof v === 'object') for (const [p, val] of Object.entries(v)) el.style.setProperty(p, String(val));
      else if (/^on[a-z]+$/.test(k)) { if (typeof v === 'function') el.addEventListener(k.slice(2), v); }
      else if (BLOCKED_ATTR.test(k)) continue;
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
    for (const c of children.flat(Infinity)) {
      if (c == null || c === false) continue;
      el.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
    return el;
  }

  const LEVEL_CLASS = { LOW: 'low', MODERATE: 'moderate', HIGH: 'high', CRITICAL: 'critical' };
  const levelClass = (level) => LEVEL_CLASS[level] || 'info';
  const sevClass = (s) => ({ critical: 'critical', high: 'high', medium: 'moderate', low: 'low', info: 'info' }[s] || 'info');
  const chip = (text, cls = 'info', title) => h('span', { class: `mg-chip mg-${cls}`, text, title });

  /** Everything the user reads about a level, in one place. */
  const LEVELS_ID = {
    LOW: { name: 'RENDAH', glyph: '✓', headline: 'Tidak ada tanda bahaya yang kuat.', sub: 'Tetap waspada: hasil ini bukan jaminan aman.' },
    MODERATE: { name: 'SEDANG', glyph: '!', headline: 'Ada tanda mencurigakan. Periksa dulu sebelum bertindak.', sub: 'Pastikan pengirim dan tautan sebelum membuka apa pun.' },
    HIGH: { name: 'TINGGI', glyph: '▲', headline: 'Kemungkinan besar berbahaya. Jangan klik atau buka apa pun.', sub: 'Verifikasi pengirim lewat jalur lain yang resmi.' },
    CRITICAL: { name: 'KRITIS', glyph: '✕', headline: 'BAHAYA. Jangan klik tautan, buka lampiran, atau membalas.', sub: 'Laporkan ke tim keamanan lalu hapus email ini.' },
  };
  const levelInfo = (level) => LEVELS_ID[level] || { name: String(level || '—'), glyph: '?', headline: '', sub: '' };

  const CATEGORY_ID = { sender: 'Pengirim', content: 'Isi pesan', url: 'Tautan', attachment: 'Lampiran', auth: 'Autentikasi', header: 'Header', intel: 'Intelijen', correlation: 'Gabungan' };
  const SEV_ID = { critical: 'KRITIS', high: 'TINGGI', medium: 'SEDANG', moderate: 'SEDANG', low: 'RENDAH', info: 'INFO' };

  function fmtTime(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    const diff = Date.now() - ts;
    if (diff < 60000) return 'baru saja';
    if (diff < 3600000) return `${Math.floor(diff / 60000)} menit lalu`;
    if (diff < 86400000 && new Date().getDate() === d.getDate()) return `hari ini ${d.toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' })}`;
    return d.toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'short' });
  }

  /** Segmented 0-100 meter: hard blocks, no animation (the value is on screen immediately). */
  function meter(score, level) {
    const pct = Math.max(0, Math.min(100, Math.round(score)));
    const on = Math.ceil(pct / 10);
    const cells = [];
    for (let i = 0; i < 10; i++) cells.push(h('span', { class: `mg-seg${i < on ? ' on' : ''}` }));
    return h('div', { class: `mg-meter mg-${levelClass(level)}`, role: 'img', 'aria-label': `Skor risiko ${pct} dari 100, tingkat ${levelInfo(level).name}` }, cells);
  }

  const kv = (k, v, cls) => h('div', { class: 'mg-kv' }, h('span', { class: 'mg-k', text: k }), h('span', { class: `mg-v ${cls || ''}`, text: v == null || v === '' ? '—' : String(v) }));

  function section(title, count, body, open = true) {
    return h('details', { class: 'mg-section', open: open ? true : null },
      h('summary', null, h('span', { class: 'mg-section-title', text: title }), count != null ? h('span', { class: 'mg-count', text: String(count) }) : null),
      h('div', { class: 'mg-section-body' }, body));
  }

  /* ------------------------------ sections ------------------------------ */

  const shortEvidence = (e) => (String(e).length > 150 ? `${String(e).slice(0, 147)}…` : String(e));

  /** "Kenapa?": the 3 strongest findings in plain words, each with its first piece of evidence. */
  function renderReasons(report) {
    const top = report.findings.filter((f) => f.points >= 6).slice(0, 3);
    if (!top.length) {
      return h('p', { class: 'mg-muted', text: report.findings.length ? 'Hanya ada tanda ringan yang tidak berarti jika berdiri sendiri. Lihat daftar lengkap di bawah.' : 'Pemeriksaan tidak menemukan tanda phishing. Ini bukan jaminan aman.' });
    }
    return h('ol', { class: 'mg-reasons' }, top.map((f) => h('li', { class: `mg-reason mg-sev-${sevClass(f.severity)}` },
      h('span', { class: 'mg-reason-title', text: f.title }),
      f.evidence?.length ? h('code', { class: 'mg-reason-ev', text: shortEvidence(f.evidence[0]) }) : null)));
  }

  function renderFindings(report) {
    if (!report.findings.length) return h('p', { class: 'mg-muted', text: 'Tidak ada tanda yang ditemukan oleh pemeriksaan lokal. Ini bukan jaminan aman.' });
    return h('ol', { class: 'mg-findings' }, report.findings.map((f) => h('li', { class: `mg-finding mg-sev-${sevClass(f.severity)}` },
      h('details', null,
        h('summary', null,
          h('span', { class: 'mg-finding-title', text: f.title }),
          h('span', { class: 'mg-finding-meta' },
            chip(CATEGORY_ID[f.category] || f.category, 'info'),
            chip(`+${f.points}`, sevClass(f.severity), `keyakinan ${Math.round(f.confidence * 100)}% × bobot ${f.weight}`))),
        h('div', { class: 'mg-finding-body' },
          f.evidence?.length ? h('ul', { class: 'mg-evidence' }, f.evidence.map((e) => h('li', null, h('code', { text: e })))) : null,
          h('p', { class: 'mg-why', text: f.explanation }))))));
  }

  const RESULT_CLASS = { pass: 'low', fail: 'critical', softfail: 'high', none: 'info', neutral: 'info', temperror: 'moderate', permerror: 'moderate', bestguesspass: 'info' };
  const RESULT_ID = { pass: 'LOLOS', fail: 'GAGAL', softfail: 'GAGAL RINGAN', none: 'TIDAK ADA', neutral: 'NETRAL', temperror: 'GALAT SEMENTARA', permerror: 'GALAT TETAP', bestguesspass: 'KEMUNGKINAN LOLOS' };

  function renderAuth(report) {
    const a = report.authentication;
    if (!a || !a.available) {
      return h('div', null,
        h('p', { class: 'mg-muted', text: (a?.notes && a.notes[0]) || 'Header pesan belum tersedia, jadi SPF/DKIM/DMARC belum bisa dinilai.' }),
        h('p', { class: 'mg-muted', text: 'Tips: buka Dasbor → Analisis Email lalu tempelkan sumber email (Gmail: ⋮ → Tampilkan asli) untuk pemeriksaan keaslian pengirim yang lengkap.' }));
    }
    const row = (name, res, detail, expl) => h('div', { class: 'mg-auth-row' },
      h('span', { class: 'mg-auth-name', text: name }),
      chip(RESULT_ID[String(res || '').toLowerCase()] || String(res || 'T/A').toUpperCase(), RESULT_CLASS[String(res || '').toLowerCase()] || 'info'),
      h('span', { class: 'mg-auth-detail', text: detail || '' }),
      expl ? h('p', { class: 'mg-why', text: expl }) : null);
    const out = [h('p', { class: 'mg-note', text: 'SPF, DKIM, dan DMARC memeriksa apakah email benar-benar dikirim oleh domain yang tertulis. "Lolos" tidak berarti email aman.' })];
    out.push(row('SPF', a.spf?.result, a.spf?.domain ? `domain pengirim teknis: ${a.spf.domain}` : '', a.spf?.explanation));
    if (a.dkim?.length) a.dkim.slice(0, 3).forEach((d, i) => out.push(row(i ? `DKIM #${i + 1}` : 'DKIM', d.result, d.domain ? `domain penanda tangan: ${d.domain}` : '', i ? '' : d.explanation)));
    else out.push(row('DKIM', 'none', '', 'Tidak ada hasil DKIM yang tercatat.'));
    out.push(row('DMARC', a.dmarc?.result, a.dmarc ? [a.dmarc.headerFrom && `header.from: ${a.dmarc.headerFrom}`, a.dmarc.policy && `kebijakan: ${a.dmarc.policy}`].filter(Boolean).join(' · ') : '', a.dmarc?.explanation));
    if (a.arc) out.push(row('ARC', a.arc.result, a.arc.instances ? `${a.arc.instances} perantara tersegel` : '', a.arc.explanation));
    const al = a.alignment;
    if (al) out.push(row('Keselarasan', al.aligned ? 'pass' : (al.anyPassing ? 'fail' : 'none'), `Domain pengirim: ${al.fromDomain || '—'} · SPF ${al.spfAligned ? 'selaras' : 'tidak selaras'} · DKIM ${al.dkimAligned ? 'selaras' : 'tidak selaras'}`));
    const rc = report.received;
    if (rc) out.push(h('div', { class: 'mg-auth-row' }, h('span', { class: 'mg-auth-name', text: 'Jalur' }), h('span', { class: 'mg-auth-detail', text: `${rc.hops} server perantara${rc.originIp ? ` · IP asal ${rc.originIp}` : ''}${rc.anomalies?.length ? ` · ⚠ ${rc.anomalies.join('; ')}` : ''}` })));
    for (const n of a.notes || []) out.push(h('p', { class: 'mg-note', text: n }));
    return h('div', { class: 'mg-auth' }, out);
  }

  const INTEL_ID = { match: 'ADA DI DAFTAR', clean: 'BERSIH', unknown: 'TIDAK DIKENAL', listed: 'TERCANTUM', online: 'AKTIF', offline: 'NONAKTIF', verified: 'TERVERIFIKASI', unverified: 'BELUM TERVERIFIKASI' };
  function intelChips(i) {
    if (!i) return null;
    const out = [];
    const t = (v) => INTEL_ID[v] || v;
    if (i.safeBrowsing) out.push(chip(`Safe Browsing: ${t(i.safeBrowsing)}`, i.safeBrowsing === 'match' ? 'critical' : 'low'));
    if (i.virusTotal) out.push(chip(`VirusTotal: ${t(i.virusTotal)}`, i.virusTotal === 'unknown' ? 'info' : /^0\//.test(i.virusTotal) ? 'low' : 'high'));
    if (i.urlhaus) out.push(chip(`URLhaus: ${t(i.urlhaus)}`, i.urlhaus === 'clean' ? 'low' : 'critical'));
    if (i.phishtank) out.push(chip(`PhishTank: ${t(i.phishtank)}`, i.phishtank === 'clean' ? 'low' : 'critical'));
    return out.length ? h('div', { class: 'mg-chips' }, out) : null;
  }

  const VIA = { link: 'tautan di email', fragment: 'di bagian #fragment', path: 'di jalur alamat' };
  const viaText = (v) => VIA[v] || (v.startsWith('base64:') ? `nilai base64 dari “${v.slice(7)}”` : v.startsWith('param:') ? `parameter “${v.slice(6)}”` : v);
  const TRACE_REASON = {
    'private-address': 'menuju alamat privat/internal', 'internal-host': 'menuju nama host internal',
    'ipv6-literal': 'memakai alamat IPv6 langsung', 'numeric-host': 'memakai host angka yang disamarkan', 'not-http': 'bukan http(s)',
    'has-credentials': 'memuat nama pengguna/kata sandi', 'too-many-redirects': 'punya terlalu banyak pengalihan', 'invalid-url': 'bukan URL yang valid',
  };

  function traceView(t) {
    if (t.error) return h('p', { class: 'mg-note', text: t.message || 'Penelusuran tidak tersedia.' });
    const rows = [];
    if (t.status === 'refused' || t.status === 'blocked') rows.push(h('p', { class: 'mg-note', text: `Dihentikan demi keamanan Anda: ${t.status === 'blocked' ? 'pengalihan' : 'tautan'} ini ${TRACE_REASON[t.reason] || t.reason}.` }));
    else if (t.status === 'timeout') rows.push(h('p', { class: 'mg-note', text: 'Server tidak menjawab tepat waktu.' }));
    else if (t.status === 'error') rows.push(h('p', { class: 'mg-note', text: 'Tautan tidak dapat dijangkau (offline, diblokir, atau ditolak server).' }));
    else if (t.status === 'unavailable') rows.push(h('p', { class: 'mg-note', text: 'Pengamatan pengalihan tidak tersedia; tidak ada permintaan yang dikirim.' }));
    if (t.hops?.length) rows.push(h('ol', { class: 'mg-chain' }, t.hops.map((x) => h('li', null, h('code', { text: x.to }), ` (HTTP ${x.status} dari ${x.from.replace(/^[a-z]+:\/\//i, '').slice(0, 40)})`))));
    if (t.final) rows.push(h('div', null, t.redirected ? 'Tujuan akhir: ' : 'Tidak ada pengalihan. Tujuan: ', h('code', { text: t.final }), t.httpStatus ? ` (HTTP ${t.httpStatus})` : ''));
    if (t.listed) rows.push(h('p', { class: 'pp-msg err', text: `Tujuannya ada di daftar ancaman “${t.listed}”. Jangan dibuka.` }));
    if (t.flags?.length) rows.push(h('ul', { class: 'mg-url-flags' }, t.flags.map((f) => h('li', { text: `Tujuan: ${f}` }))));
    if (t.status === 'ok' && !t.listed && !t.flags?.length) rows.push(h('p', { class: 'mg-muted', text: 'Alamat tujuannya sendiri tidak tampak mencurigakan. Ini bukan bukti halamannya aman.' }));
    return h('div', { class: 'mg-trace' }, rows);
  }

  function traceControl(report, index, opts) {
    const slot = h('div', null);
    const btn = h('button', { class: 'mg-btn sm', type: 'button', text: 'Telusuri pengalihan…' });
    btn.addEventListener('click', async () => {
      if (!window.confirm('Telusuri tautan ini?\n\nMailGuard akan mengirim SATU permintaan ke server tautan (tanpa cookie, tanpa referrer) untuk melihat ke mana tautan dialihkan. Server pengirim bisa melihat alamat IP Anda dan bahwa tautan ini diperiksa. Halamannya tidak dibuka atau dijalankan.')) return;
      btn.disabled = true; btn.textContent = 'Menelusuri…';
      let res = null;
      try { res = await opts.onTrace(index); } catch { res = null; }
      btn.remove();
      slot.replaceChildren(res?.ok ? traceView(res.trace) : traceView({ error: true, message: res?.message || 'Penelusuran gagal.' }));
    });
    slot.append(btn);
    return slot;
  }

  const URL_LEVEL = { low: 'low', moderate: 'moderate', high: 'high', critical: 'critical' };
  const URL_LEVEL_ID = { low: 'RENDAH', moderate: 'SEDANG', high: 'TINGGI', critical: 'KRITIS' };

  function renderUrls(report, opts = {}) {
    if (!report.urls.length) return h('p', { class: 'mg-muted', text: 'Tidak ada tautan di email ini.' });
    const legend = h('p', { class: 'mg-note', text: 'Tautan berisiko diberi warna stabilo di dalam email: kuning = sedang, oranye = tinggi, merah = kritis. Alamat di bawah ditulis aman (tidak bisa diklik).' });
    return h('div', null, legend, h('ul', { class: 'mg-urls' }, report.urls.slice(0, 40).map((u, idx) => {
      const lv = URL_LEVEL[u.level] || (u.risk === 'high' ? 'high' : u.risk === 'medium' ? 'moderate' : 'low');
      return h('li', { class: `mg-url mg-lv-${lv}` },
        h('div', { class: 'mg-url-head' }, chip(URL_LEVEL_ID[lv], lv), h('code', { class: 'mg-url-text', text: u.display, title: 'Ditulis aman agar tidak bisa diklik' })),
        u.text ? h('div', { class: 'mg-url-label', text: `teks tautan: “${u.text}”` }) : null,
        u.flags.length ? h('ul', { class: 'mg-url-flags' }, u.flags.map((f) => h('li', { text: f.detail }))) : null,
        u.chain?.length > 1 ? h('details', { class: 'mg-chain-box' }, h('summary', { text: `Pengalihan tersembunyi (${u.chain.length - 1} tujuan tertanam, dibongkar tanpa internet)` }),
          h('ol', { class: 'mg-chain' }, u.chain.map((c) => h('li', null, h('code', { text: c.href }), ` — ${viaText(c.via)}`)))) : null,
        u.redirect ? h('div', { class: 'mg-muted' }, `${u.redirect.source} melihat tautan ini berakhir di: `, u.redirect.final ? h('code', { text: u.redirect.final }) : 'tidak diketahui', u.redirect.hops?.length > 1 ? ` (${u.redirect.hops.length} lompatan)` : '') : null,
        intelChips(u.intel),
        opts.onTrace && u.traceable ? traceControl(report, idx, opts) : null);
    })));
  }

  const KIND_ID = { executable: 'program', 'macro-document': 'dokumen makro', 'disk-image': 'image disk', archive: 'arsip', html: 'HTML', 'legacy-office': 'Office lama', document: 'dokumen', image: 'gambar', 'no-extension': 'tanpa ekstensi', other: 'lainnya' };
  function renderAttachments(report) {
    if (!report.attachments.length) return h('p', { class: 'mg-muted', text: 'Tidak ada lampiran. MailGuard memeriksa nama, jenis yang dinyatakan, dan (atas permintaan) hash file. Lampiran tidak pernah dibuka atau dijalankan.' });
    return h('ul', { class: 'mg-atts' }, report.attachments.map((a) => h('li', { class: `mg-att ${a.flags.length ? 'mg-lv-high' : ''}` },
      h('div', { class: 'mg-att-head' }, h('code', { text: a.name }), chip(KIND_ID[a.kind] || a.kind, a.flags.length ? 'high' : 'info')),
      a.mime ? h('div', { class: 'mg-muted', text: `jenis yang dinyatakan: ${a.mime}` }) : null,
      a.sha256 ? h('div', { class: 'mg-muted' }, 'SHA-256: ', h('code', { text: a.sha256 })) : (a.hashStatus === 'too-large' ? h('div', { class: 'mg-muted', text: 'Hash dilewati: ukuran file melebihi batas.' }) : null),
      a.flags.length ? h('div', { class: 'mg-chips' }, a.flags.map((f) => chip((report.findings.find((x) => x.id === f) || {}).title || f.replace('attachment.', ''), 'moderate'))) : h('div', { class: 'mg-muted', text: a.note || 'Tidak ada ciri berisiko dari nama dan jenisnya.' }))));
  }

  const PROVIDER_STATUS_ID = { ok: 'OK', error: 'GALAT', skipped: 'DILEWATI', disabled: 'NONAKTIF', 'no-key': 'TANPA KUNCI', 'rate-limited': 'DIBATASI' };
  function renderIntel(report) {
    const intel = report.intel || {};
    const rows = [];
    if (intel.pending) rows.push(h('p', { class: 'mg-note mg-pending', text: 'Pengecekan intelijen ancaman sedang berjalan di latar belakang; skor akan diperbarui bila ada temuan.' }));
    if (intel.error) rows.push(h('p', { class: 'mg-note', text: intel.error }));
    if (!intel.pending && !intel.error && !intel.providers?.length) rows.push(h('p', { class: 'mg-muted', text: 'Mode offline: hanya mesin heuristik lokal yang dipakai. Tidak ada data yang keluar dari perangkat ini.' }));
    for (const p of intel.providers || []) rows.push(h('div', { class: 'mg-auth-row' }, h('span', { class: 'mg-auth-name', text: p.label }), chip(PROVIDER_STATUS_ID[p.status] || p.status, p.status === 'ok' ? 'low' : 'info'), h('span', { class: 'mg-auth-detail', text: p.status === 'ok' ? `${p.checked} diperiksa · ${p.matches} tercantum` : p.message })));
    const sh = intel.shared;
    if (sh && (sh.urls?.length || sh.domains?.length || sh.ips?.length || sh.hashes?.length)) {
      rows.push(h('details', { class: 'mg-shared' }, h('summary', { text: 'Persis apa yang dibagikan ke layanan luar' }),
        h('ul', null, [...sh.urls.map((x) => h('li', null, 'URL: ', h('code', { text: x }))), ...sh.domains.map((x) => h('li', null, 'Domain: ', h('code', { text: x }))), ...sh.ips.map((x) => h('li', null, 'IP: ', h('code', { text: x }))), ...(sh.hashes || []).map((x) => h('li', null, 'SHA-256 file: ', h('code', { text: x })))]),
        h('p', { class: 'mg-muted', text: 'Isi email, subjek, alamat pengirim, dan isi lampiran tidak pernah dibagikan (hanya SHA-256 file yang Anda hash, bila pengecekan file VirusTotal aktif).' })));
    }
    rows.push(h('p', { class: 'mg-muted', text: 'Hasil "bersih" bukan bukti aman: halaman phishing baru sering belum tercatat selama beberapa jam.' }));
    return h('div', null, rows);
  }

  function renderDetails(report) {
    const c = report.coverage || {};
    const yn = (v) => (v ? 'ya' : 'tidak');
    return h('div', { class: 'mg-details' },
      kv('Mesin', `MailGuard ${report.engineVersion}`),
      kv('Sumber', report.source),
      kv('Sensitivitas', { low: 'rendah', balanced: 'seimbang', high: 'tinggi' }[report.settings?.sensitivity] || report.settings?.sensitivity),
      kv('Header dianalisis', yn(c.headers)),
      kv('Tautan / lampiran', `${c.links ?? 0} / ${c.attachments ?? 0}`),
      kv('Teks dianalisis', `${c.textChars ?? 0} karakter`),
      kv('Struktur HTML', yn(c.htmlStructure)),
      kv('Intelijen eksternal', c.intel ? 'dipakai' : 'tidak dipakai'),
      kv('Waktu analisis', `${report.durationMs} md`),
      kv('Alamat balasan', (report.email.replyTo || []).join(', ')),
      kv('Return-Path', report.email.returnPath));
  }

  /**
   * @param {object} report
   * @param {{compact?:boolean, onCopy?:Function, onRescan?:Function, onTrace?:Function, note?:string}} [opts]
   */
  function renderReport(report, opts = {}) {
    const lvl = levelClass(report.risk.level);
    const info = levelInfo(report.risk.level);
    const verdict = h('header', { class: `mg-verdict mg-lv-${lvl}`, 'aria-live': 'polite' },
      h('div', { class: 'mg-verdict-top' },
        h('span', { class: 'mg-verdict-glyph', 'aria-hidden': 'true', text: info.glyph }),
        h('div', { class: 'mg-verdict-name' }, h('span', { class: 'mg-verdict-kicker', text: 'TINGKAT RISIKO' }), h('span', { class: 'mg-verdict-level', text: info.name })),
        h('div', { class: 'mg-verdict-score' }, h('b', { text: String(report.risk.score) }), h('span', { text: '/100' }))),
      meter(report.risk.score, report.risk.level),
      h('p', { class: 'mg-verdict-headline', text: info.headline }),
      h('p', { class: 'mg-verdict-sub', text: info.sub }),
      h('div', { class: 'mg-verdict-mail' },
        h('div', { class: 'mg-subject', text: report.email.subject || '(tanpa subjek)' }),
        h('div', { class: 'mg-sender' }, h('span', { class: 'mg-sender-name', text: report.email.senderName || '' }), ' ', h('code', { text: report.email.senderEmail ? `<${report.email.senderEmail}>` : '(pengirim tidak diketahui)' }))));

    const actions = h('div', { class: 'mg-actions' },
      opts.onRescan ? h('button', { class: 'mg-btn primary', type: 'button', onclick: opts.onRescan, text: 'Periksa ulang' }) : null,
      opts.onCopy ? h('button', { class: 'mg-btn ghost', type: 'button', onclick: () => opts.onCopy(reportToText(report)), text: 'Salin laporan' }) : null);

    const n = (arr) => arr?.length || 0;
    const suspiciousUrls = report.urls.filter((u) => (u.level || (u.risk === 'low' ? 'low' : 'moderate')) !== 'low').length;
    const attFlag = report.attachments.filter((a) => a.flags.length).length;
    const authIssues = report.findings.filter((f) => f.category === 'auth' && f.points >= 15).length;
    const pending = report.intel?.pending || opts.note;

    return h('div', { class: 'mg-report' },
      verdict,
      pending ? h('p', { class: 'mg-note mg-pending', text: opts.note || 'Pengecekan intelijen ancaman sedang berjalan; skor bisa berubah.' }) : null,
      h('section', { class: 'mg-block' }, h('h3', { class: 'mg-block-title', text: 'Kenapa?' }), renderReasons(report)),
      h('section', { class: 'mg-block mg-block-do' }, h('h3', { class: 'mg-block-title', text: 'Yang sebaiknya Anda lakukan' }),
        h('ol', { class: 'mg-recs' }, report.recommendations.slice(0, 4).map((r) => h('li', { text: r }))),
        report.recommendations.length > 4 ? h('details', { class: 'mg-chain-box' }, h('summary', { text: `Saran lainnya (${report.recommendations.length - 4})` }),
          h('ol', { class: 'mg-recs mg-recs-more' }, report.recommendations.slice(4).map((r, i) => h('li', { 'data-n': String(i + 5), text: r })))) : null),
      actions,
      section('Semua temuan', n(report.findings), renderFindings(report), !opts.compact),
      section('Tautan', `${suspiciousUrls} mencurigakan dari ${n(report.urls)}`, renderUrls(report, opts), suspiciousUrls > 0 && !opts.compact),
      section('Lampiran', `${attFlag} berisiko dari ${n(report.attachments)}`, renderAttachments(report), attFlag > 0 && !opts.compact),
      section('Keaslian pengirim (SPF, DKIM, DMARC)', authIssues || null, renderAuth(report), false),
      section('Intelijen ancaman', report.intel?.used ? 'aktif' : 'nonaktif', renderIntel(report), false),
      section('Rincian teknis', null, h('div', null, h('p', { class: 'mg-explanation', text: report.explanation }), renderDetails(report)), false));
  }

  /* ------------------------------ plain-text report ------------------------------ */

  function reportToText(r) {
    const info = levelInfo(r.risk.level);
    const lines = [];
    lines.push('Laporan Deteksi MailGuard', '');
    lines.push('Email:');
    lines.push(`- Pengirim: ${r.email.senderEmail || '(tidak diketahui)'}${r.email.senderName ? ` (${r.email.senderName})` : ''}`);
    lines.push(`- Subjek: ${r.email.subject || '(tidak ada)'}`);
    lines.push(`- Skor risiko: ${r.risk.score}/100`);
    lines.push(`- Tingkat: ${info.name} (${r.risk.level})`, '');
    lines.push('Temuan:');
    if (!r.findings.length) lines.push('  (tidak ada)');
    r.findings.forEach((f, i) => {
      lines.push(`${i + 1}. ${f.title} [+${f.points}]`);
      for (const e of f.evidence || []) lines.push(`     bukti: ${e}`);
    });
    lines.push('', 'Autentikasi:');
    const a = r.authentication;
    lines.push(a && a.available
      ? `- SPF=${a.spf?.result || 't/a'}, DKIM=${(a.dkim || []).map((d) => d.result).join('/') || 'tidak ada'}, DMARC=${a.dmarc?.result || 't/a'}, selaras=${a.alignment?.aligned ? 'ya' : 'tidak'}`
      : '- header belum tersedia');
    lines.push('', 'Saran tindakan:');
    for (const x of r.recommendations) lines.push(`- ${x}`);
    lines.push('', `Penjelasan: ${r.explanation}`, '', `Dibuat oleh MailGuard ${r.engineVersion} (${r.coverage?.intel ? 'dengan' : 'tanpa'} intelijen ancaman eksternal). URL ditulis aman (defanged).`);
    return lines.join('\n');
  }

  root.MailGuardUI = Object.freeze({ h, chip, meter, kv, section, levelClass, levelInfo, sevClass, fmtTime, renderReport, reportToText, CATEGORY_ID, SEV_ID });
})(globalThis);
