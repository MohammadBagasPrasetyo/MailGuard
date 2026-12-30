/**
 * MailGuardPanel - floating result panel injected into the webmail page.
 *
 * - Lives in a CLOSED shadow root: the page's scripts/styles cannot read or
 *   restyle it, and our styles cannot leak into the page.
 * - Never touches the email DOM (read-only integration).
 * - All report text is rendered through MailGuardUI (textContent only).
 */
(function (root) {
  'use strict';

  const UI = root.MailGuardUI;
  const { h } = UI;

  function logo() {
    return h('svg', { class: 'mg-logo', viewBox: '0 0 24 24', 'aria-hidden': 'true' },
      h('path', { d: 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z', fill: 'none', stroke: '#00e5ff', 'stroke-width': 1.8, 'stroke-linejoin': 'round' }),
      h('path', { d: 'm8.5 12.2 2.3 2.3 4.7-4.9', fill: 'none', stroke: '#00e5ff', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
  }

  function create({ onScan, onHide, onHash, onTrace }) {
    const host = document.createElement('div');
    host.id = 'mailguard-root';
    for (const [k, v] of Object.entries({ all: 'initial', position: 'fixed', right: '16px', bottom: '16px', 'z-index': '2147483000', display: 'none' })) host.style.setProperty(k, v, 'important');
    const shadow = host.attachShadow({ mode: 'closed' });

    const css = document.createElement('link');
    css.rel = 'stylesheet';
    css.href = chrome.runtime.getURL('ui/mailguard.css');
    shadow.append(css);

    const wrap = h('div', { class: 'mg', style: { display: 'flex', 'flex-direction': 'column', 'align-items': 'flex-end' } });
    const body = h('div', { class: 'mg-panel-body' });
    const levelSlot = h('span', null);
    const panel = h('section', { class: 'mg-panel mg-hidden', role: 'dialog', 'aria-label': 'Hasil analisis MailGuard' },
      h('div', { class: 'mg-panel-head' },
        h('span', { class: 'mg-brand' }, logo(), 'MailGuard'),
        levelSlot,
        h('button', { class: 'mg-icon-btn', type: 'button', title: 'Ciutkan', 'aria-label': 'Ciutkan panel', onclick: () => setExpanded(false), text: '–' }),
        h('button', { class: 'mg-icon-btn', type: 'button', title: 'Sembunyikan sampai email berikutnya', 'aria-label': 'Sembunyikan MailGuard', onclick: () => { hide(); if (onHide) onHide(); }, text: '×' })),
      body);
    const fabScore = h('span', { class: 'mg-fab-score', text: '…' });
    const fabLabel = h('span', { text: 'MailGuard' });
    const fab = h('button', { class: 'mg-fab', type: 'button', 'aria-label': 'Buka hasil analisis MailGuard', onclick: () => setExpanded(!expanded) }, fabScore, fabLabel);
    wrap.append(panel, fab);
    shadow.append(wrap);

    let expanded = false;
    let shownFor = null;
    let current = null;
    let hashing = false;
    const hashBtn = h('button', { class: 'mg-btn', type: 'button', onclick: () => onHash && onHash() });
    const hashNote = h('p', { class: 'mg-note', text: 'Setiap lampiran dibaca ke memori hanya untuk menghitung SHA-256 / SHA-1 lalu dicocokkan dengan daftar ancaman Anda. File tidak pernah dibuka, disimpan, atau dijalankan.' });
    const hashBox = h('div', { class: 'mg-hashbox' }, hashBtn, hashNote);
    const hlNote = h('p', { class: 'mg-note', style: { display: 'none' } });
    function syncHash() {
      const need = current && current.attachments?.length && current.attachments.some((a) => !a.sha256 && a.hashStatus !== 'too-large');
      hashBox.style.display = need ? '' : 'none';
      hashBtn.disabled = hashing;
      hashBtn.textContent = hashing ? 'Menghitung hash lampiran…' : 'Hitung hash lampiran';
    }

    function setExpanded(v) {
      expanded = v;
      panel.classList.toggle('mg-hidden', !v);
      fab.setAttribute('aria-expanded', String(v));
    }

    function setFab(cls, score, label) {
      fab.className = `mg-fab ${cls || ''}`;
      fabScore.replaceChildren(typeof score === 'object' ? score : document.createTextNode(String(score)));
      fabLabel.textContent = label;
    }

    function copy(text) {
      const done = () => { fabLabel.textContent = 'Tersalin ✓'; setTimeout(() => { fabLabel.textContent = current ? `Risiko ${UI.levelInfo(current.risk.level).name}` : 'MailGuard'; }, 1400); };
      if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(done).catch(() => {});
    }

    function show() { host.style.setProperty('display', 'block', 'important'); }
    function hide() { host.style.setProperty('display', 'none', 'important'); }

    return {
      mount() { if (!host.isConnected) document.documentElement.append(host); },
      destroy() { host.remove(); },
      show, hide,
      showReady() {
        current = null; show();
        setFab('', '▶', 'Periksa email');
        levelSlot.replaceChildren();
        body.replaceChildren(h('div', { class: 'mg-empty' },
          h('p', { text: 'Pemindaian otomatis nonaktif.' }),
          h('button', { class: 'mg-btn primary', type: 'button', onclick: onScan, text: 'Periksa email' })));
      },
      showLoading() {
        show();
        setFab('', h('span', { class: 'mg-spinner' }), 'Memeriksa…');
      },
      showMessage(text) {
        current = null; show();
        setFab('', '!', 'MailGuard');
        levelSlot.replaceChildren();
        body.replaceChildren(h('div', { class: 'mg-empty' }, h('p', { text }), h('button', { class: 'mg-btn primary', type: 'button', onclick: onScan, text: 'Periksa email' })));
      },
      setReport(report) {
        current = report; show();
        const lvl = UI.levelClass(report.risk.level);
        setFab(`mg-${lvl}`, report.risk.score, `Risiko ${UI.levelInfo(report.risk.level).name}`);
        levelSlot.replaceChildren(UI.chip(UI.levelInfo(report.risk.level).name, lvl));
        panel.dataset.level = lvl;
        const scrollTop = body.scrollTop;
        body.replaceChildren(UI.renderReport(report, { compact: true, onCopy: copy, onRescan: onScan, onTrace }), hlNote, hashBox);
        syncHash();
        if (shownFor === report.id) body.scrollTop = scrollTop;
        // surface dangerous mail automatically, once per report
        if (shownFor !== report.id && ['HIGH', 'CRITICAL'].includes(report.risk.level)) setExpanded(true);
        shownFor = report.id;
      },
      setHashing(v) { hashing = v; syncHash(); },
      setHighlightInfo(info, cfg) {
        const on = cfg && cfg.enabled && info && (info.links || info.text);
        hlNote.style.display = on ? '' : 'none';
        if (!on) return;
        const parts = [];
        if (info.links) parts.push(`${info.links} tautan`);
        if (info.text) parts.push(`${info.text} frasa`);
        hlNote.textContent = `Stabilo: ${parts.join(' dan ')} ditandai di email (kuning = sedang, oranye = tinggi, merah = kritis). Hanya tampilan, isi email tidak diubah.`;
      },
      currentId: () => current?.id || null,
    };
  }

  root.MailGuardPanel = Object.freeze({ create });
})(globalThis);
