/* MailGuard popup: protection status, last scan, manual scan, threat summary.
   All analysis happens in the service worker; this file only renders state. */
(function () {
  'use strict';

  const UI = globalThis.MailGuardUI;
  const { h } = UI;
  const app = document.getElementById('app');

  const send = (msg) => chrome.runtime.sendMessage(msg);
  const ERRORS = {
    'no-mail-tab': 'Buka webmail Anda (Gmail, Outlook, Yahoo, Zoho, atau situs yang sudah Anda aktifkan) di sebuah tab, buka satu email, lalu periksa lagi.',
    'no-email-open': 'Tidak ada email yang terbuka. Buka sebuah email terlebih dahulu.',
    'permission-missing': 'Izin untuk situs ini tidak diberikan.',
    'bad-origin': 'Halaman ini tidak bisa diaktifkan (hanya situs https://).',
    'empty-body': 'Isi email masih dimuat. Coba lagi sebentar lagi.',
    busy: 'Pemeriksaan sedang berjalan.',
    forbidden: 'Tidak diizinkan.',
  };

  let state = null;
  let onMail = false;
  let site = { status: 'none', origin: null };
  let tabId = null;
  let busy = false;
  let notice = null;

  async function load() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    tabId = tab?.id ?? null;
    site = (await send({ type: 'MG_SITE_STATUS', url: tab?.url || '' })) || site;
    onMail = site.status === 'builtin' || site.status === 'custom';
    state = await send({ type: 'MG_GET_STATE', tabId: onMail ? tabId : null });
    render();
  }

  /** Opt in to ONE webmail origin: the browser asks the user, then the worker registers the scripts. */
  async function enableSite() {
    notice = null;
    try {
      const granted = await chrome.permissions.request({ origins: [`${site.origin}/*`] });
      if (!granted) { notice = { err: true, text: ERRORS['permission-missing'] }; render(); return; }
      const res = await send({ type: 'MG_ENABLE_SITE', origin: site.origin, tabId });
      notice = res?.ok ? { err: false, text: 'Aktif untuk situs ini. Buka sebuah email (muat ulang tab jika belum muncul).' } : { err: true, text: ERRORS[res?.error] || 'Gagal mengaktifkan situs ini.' };
    } catch {
      notice = { err: true, text: 'Gagal mengaktifkan situs ini.' };
    }
    await load();
  }

  async function disableSite() {
    const res = await send({ type: 'MG_DISABLE_SITE', origin: site.origin });
    notice = res?.ok ? { err: false, text: 'MailGuard tidak lagi aktif di situs ini.' } : { err: true, text: 'Gagal menonaktifkan situs ini.' };
    await load();
  }

  async function scan() {
    if (busy) return;
    busy = true;
    notice = null;
    render();
    try {
      const res = await send({ type: 'MG_SCAN_ACTIVE_TAB' });
      if (!res?.ok) notice = { err: true, text: ERRORS[res?.error] || 'Pemeriksaan gagal.' };
      else notice = { err: false, text: `Selesai: skor ${res.report.risk.score}/100, risiko ${UI.levelInfo(res.report.risk.level).name}.` };
      state = await send({ type: 'MG_GET_STATE', tabId: onMail ? tabId : null });
      if (res?.ok) state.report = res.report;
    } catch {
      notice = { err: true, text: 'Tidak bisa menjangkau halaman. Muat ulang tab webmail lalu coba lagi.' };
    }
    busy = false;
    render();
  }

  function copy(text) {
    navigator.clipboard?.writeText(text).then(() => { notice = { err: false, text: 'Laporan disalin ke papan klip.' }; render(); }).catch(() => {});
  }

  function render() {
    if (!state?.ok) { app.replaceChildren(h('p', { class: 'pp-msg err', text: 'Layanan latar belakang MailGuard tidak merespons. Muat ulang ekstensi.' })); return; }
    const s = state.settings;
    const stats = state.stats;
    const ti = s.threatIntel.enabled && Object.values(s.threatIntel.providers).some(Boolean);

    let pill;
    if (!onMail) pill = { cls: '', text: site.status === 'candidate' ? 'Belum aktif di situs ini' : 'Buka webmail untuk memeriksa' };
    else if (s.autoScan) pill = { cls: 'ok', text: 'AKTIF · email diperiksa otomatis' };
    else pill = { cls: 'warn', text: 'Pemeriksaan otomatis mati · manual saja' };

    const logo = h('svg', { class: 'mg-logo', viewBox: '0 0 24 24', 'aria-hidden': 'true' },
      h('path', { d: 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z', fill: 'none', stroke: '#00e5ff', 'stroke-width': 1.8, 'stroke-linejoin': 'round' }),
      h('path', { d: 'm8.5 12.2 2.3 2.3 4.7-4.9', fill: 'none', stroke: '#00e5ff', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));

    const last = state.lastScan;
    const lastCard = h('section', { class: 'pp-card' }, h('h2', { text: 'Pemeriksaan terakhir' }),
      last ? h('div', { class: 'pp-last' },
        h('div', { class: `pp-last-score mg-${UI.levelClass(last.level)}`, text: String(last.score) }),
        h('div', null, UI.chip(`RISIKO ${UI.levelInfo(last.level).name}`, UI.levelClass(last.level)),
          h('div', { class: 'mg-muted', text: `${UI.fmtTime(last.ts)}${last.senderDomain ? ` · ${last.senderDomain}` : ''}` })))
        : h('p', { class: 'mg-muted', text: 'Belum ada email yang diperiksa.' }));

    const statsCard = h('section', { class: 'pp-card' }, h('h2', { text: 'Ringkasan ancaman' }),
      h('div', { class: 'pp-stats' },
        h('div', { class: 'pp-stat' }, h('b', { text: String(stats.total) }), h('span', { text: 'Diperiksa' })),
        h('div', { class: 'pp-stat safe' }, h('b', { text: String(stats.safe) }), h('span', { text: 'Aman' })),
        h('div', { class: 'pp-stat susp' }, h('b', { text: String(stats.suspicious) }), h('span', { text: 'Curiga' })),
        h('div', { class: 'pp-stat phish' }, h('b', { text: String(stats.phishing) }), h('span', { text: 'Phishing' })),
        h('div', { class: 'pp-stat crit' }, h('b', { text: String(stats.critical) }), h('span', { text: 'Kritis' }))));

    const report = state.report;
    const reportCard = report ? h('section', { class: 'pp-card' },
      h('h2', { text: onMail ? 'Email yang sedang dibuka' : 'Analisis terbaru' }),
      UI.renderReport(report, { compact: true, onCopy: copy })) : null;

    const siteCard = site.status === 'candidate'
      ? h('section', { class: 'pp-card' }, h('h2', { text: 'Webmail kantor?' }),
        h('p', { class: 'mg-muted', text: `MailGuard belum aktif di ${site.origin.replace('https://', '')}. Jika ini webmail Anda (Roundcube, Zimbra, Outlook Web App, dll.), Anda bisa mengaktifkannya untuk situs ini saja. Browser akan meminta izin; MailGuard tidak pernah meminta akses ke semua situs.` }),
        h('button', { class: 'mg-btn', type: 'button', onclick: enableSite, text: 'Aktifkan di situs ini' }))
      : site.status === 'custom'
        ? h('section', { class: 'pp-card' }, h('h2', { text: 'Situs aktif' }),
          h('p', { class: 'mg-muted', text: `Aktif di ${site.origin.replace('https://', '')} (hanya membaca).` }),
          h('button', { class: 'mg-btn ghost sm', type: 'button', onclick: disableSite, text: 'Nonaktifkan di situs ini' }))
        : null;

    const nodes = [
      h('header', { class: 'pp-head' }, logo,
        h('div', { class: 'grow' }, h('div', { class: 'pp-title', text: 'MailGuard' }), h('div', { class: 'pp-sub', text: 'Deteksi phishing email' })),
        h('button', { class: 'mg-btn ghost sm', type: 'button', title: 'Buka dasbor & pengaturan', onclick: () => chrome.runtime.openOptionsPage(), text: 'Dasbor' })),
      h('div', { class: `pp-status ${pill.cls}` }, h('span', null, h('span', { class: 'dot' }), pill.text),
        UI.chip(ti ? 'Intelijen ancaman aktif' : 'Mode offline', ti ? 'low' : 'info', ti ? 'Pengecekan reputasi ke layanan luar aktif' : 'Hanya pemeriksaan lokal: tidak ada data keluar dari perangkat')),
      h('div', { class: 'pp-row' },
        h('button', { class: 'mg-btn primary', type: 'button', disabled: busy || null, onclick: scan, text: busy ? 'Memeriksa…' : 'Periksa email ini' })),
      notice ? h('p', { class: `pp-msg ${notice.err ? 'err' : ''}`, text: notice.text }) : null,
      siteCard, lastCard, statsCard, reportCard,
      h('footer', { class: 'pp-foot' }, h('span', { text: `v${state.version}` }), h('span', { text: s.privacy.historyDetail === 'off' ? 'Riwayat: mati' : `Riwayat: ${s.privacy.historyDetail}` }))
    ];
    app.replaceChildren(...nodes.filter(Boolean));
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === 'MG_REPORT_UPDATED' && state?.report && msg.report?.id === state.report.id) {
      state.report = msg.report;
      render();
    }
  });

  load();
})();
