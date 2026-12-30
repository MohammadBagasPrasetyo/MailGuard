/**
 * Mail detector - orchestrates observer, extractor, panel, highlighter and the
 * service worker for Gmail and the other supported webmail sites.
 *
 *   observer -> detects an opened/switched email
 *            -> extractor reads sender, subject, links, attachment metadata (read-only)
 *            -> service worker runs the detection engine
 *            -> panel shows the report (and updates it if threat intel finds more)
 *
 * Auto-scan runs once per opened message; the panel's "Analyze Email" button
 * and the popup's "Scan Current Email" trigger a manual scan at any time.
 * The email is never modified, sent, replied to or deleted.
 */
(function (root) {
  'use strict';

  if (root.__mailguardLoaded) return;
  root.__mailguardLoaded = true;

  const { MailGuardExtractor: Extractor, MailGuardObserver: Observer, MailGuardPanel: Panel, MailGuardHighlighter: Highlighter } = root;
  if (!Extractor || !Observer || !Panel || !Highlighter || !root.MailGuardDom || !root.MailGuardUI) return;

  const state = {
    config: { autoScan: true, showPanel: true, fetchHeaders: true, hashing: { auto: false, maxMB: 25 }, highlight: { enabled: true, levels: ['moderate', 'high', 'critical'] } },
    payload: null,
    body: null,
    hashing: false,
    currentKey: null,
    scanning: false,
    retries: 0,
    report: null,
    dead: false,
  };

  let panel = null;
  let observer = null;
  const highlighter = Highlighter.create();

  /** (Re)draw the highlighter-pen marks for the current report. Styling only. */
  function applyHighlights() {
    if (!state.body || !state.report) { highlighter.clear(); return; }
    const info = highlighter.apply(state.body, state.report, state.config.highlight);
    if (panel) panel.setHighlightInfo(info, state.config.highlight);
  }

  /** chrome.runtime.sendMessage that survives an invalidated extension context. */
  async function send(msg) {
    if (state.dead) return null;
    try {
      return await chrome.runtime.sendMessage(msg);
    } catch (err) {
      if (/context invalidated|Receiving end/i.test(String(err?.message))) shutdown();
      return null;
    }
  }

  function shutdown() {
    state.dead = true;
    if (observer) observer.stop();
    highlighter.clear();
    if (panel) panel.destroy();
    root.__mailguardLoaded = false;
  }

  async function scan(trigger) {
    if (state.scanning || state.dead) return { ok: false, error: 'busy' };
    state.scanning = true;
    if (state.config.showPanel && panel) panel.showLoading();
    try {
      const extracted = await Extractor.extract(document, { fetchHeaders: false });
      if (!extracted.ok) {
        if (state.config.showPanel && panel) {
          if (extracted.error === 'no-email-open') panel.hide();
          else panel.showMessage('Isi email masih dimuat. Coba lagi sebentar lagi.');
        }
        return { ok: false, error: extracted.error };
      }
      state.payload = extracted.payload;
      state.body = extracted.body;
      const res = await send({ type: 'MG_ANALYZE', payload: extracted.payload, trigger });
      if (!res || !res.ok) {
        if (panel) panel.showMessage('MailGuard tidak dapat menganalisis email ini.');
        return { ok: false, error: res?.error || 'analysis-failed' };
      }
      state.report = res.report;
      if (state.config.showPanel && panel) panel.setReport(res.report);
      applyHighlights();
      if (state.config.hashing?.auto && state.payload.attachments?.length && !state.hashing) hashAttachments();
      // Vonis sudah tampil. Header asli (SPF/DKIM/DMARC) diambil SETELAH itu agar tidak menunda peringatan.
      if (state.config.fetchHeaders) enrichWithHeaders(extracted.payload);
      return { ok: true, report: res.report };
    } catch {
      if (panel) panel.showMessage('MailGuard tidak dapat membaca email ini.');
      return { ok: false, error: 'extract-failed' };
    } finally {
      state.scanning = false;
    }
  }

  /** Phase 2: ambil header asli di latar belakang, lalu analisis ulang (vonis awal sudah tampil). */
  async function enrichWithHeaders(basePayload) {
    try {
      const adapter = Extractor.adapterFor(document);
      const rawHeaders = await adapter.fetchHeaders(basePayload.messageKey, window);
      if (!rawHeaders || state.dead || state.payload?.messageKey !== basePayload.messageKey) return;
      const payload = { ...state.payload, rawHeaders, source: `${state.payload.source}+headers` };
      state.payload = payload;
      const res = await send({ type: 'MG_ANALYZE', payload, trigger: 'headers' });
      if (res?.ok && state.currentKey && state.payload === payload) {
        state.report = res.report;
        if (state.config.showPanel && panel) panel.setReport(res.report);
        applyHighlights();
      }
    } catch { /* pemeriksaan lanjutan gagal: vonis awal tetap berlaku */ }
  }

  /**
   * On-demand (or opted-in automatic) attachment hashing. Gmail only: each attachment is
   * fetched with a plain read-only GET from mail.google.com, held in memory
   * only long enough to compute SHA-256 / SHA-1, and discarded. It is never
   * opened, rendered, saved or executed; nothing is sent anywhere.
   */
  async function readCapped(resp, maxBytes) {
    const declared = Number(resp.headers.get('content-length'));
    if (declared > maxBytes) { try { resp.body?.cancel(); } catch { /* ignore */ } return null; }
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxBytes) { try { await reader.cancel(); } catch { /* ignore */ } return null; }
      chunks.push(value);
    }
    const all = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) { all.set(c, o); o += c.length; }
    return all;
  }

  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

  async function hashAttachments() {
    if (state.hashing || !state.payload?.attachments?.length) return;
    const active = Extractor.findActiveMessage(document);
    if (!active) return;
    state.hashing = true;
    if (panel) panel.setHashing(true);
    try {
      const sources = Extractor.sourcesFor(active.container);
      const maxBytes = (state.config.hashing?.maxMB || 25) * 1048576;
      const payload = { ...state.payload, attachments: state.payload.attachments.map((a) => ({ ...a })) };
      for (const att of payload.attachments) {
        const src = sources.find((s) => s.name === att.name);
        if (!src) { att.hashStatus = 'unavailable'; continue; }
        try {
          const resp = await fetch(src.url, { credentials: 'include', redirect: 'follow', cache: 'no-store' });
          if (!resp.ok || !resp.body) { att.hashStatus = 'unavailable'; continue; }
          const bytes = await readCapped(resp, maxBytes);
          if (!bytes) { att.hashStatus = 'too-large'; continue; }
          att.sha256 = hex(await crypto.subtle.digest('SHA-256', bytes));
          att.sha1 = hex(await crypto.subtle.digest('SHA-1', bytes));
          att.size = bytes.length;
          att.hashStatus = 'computed';
        } catch { att.hashStatus = 'unavailable'; }
      }
      state.payload = payload;
      const res = await send({ type: 'MG_ANALYZE', payload, trigger: 'hash' });
      if (res?.ok) { state.report = res.report; if (state.config.showPanel && panel) panel.setReport(res.report); applyHighlights(); }
    } finally {
      state.hashing = false;
      if (panel) panel.setHashing(false);
    }
  }

  /** Called (debounced) on any DOM/navigation change. Cheap: selector queries only. */
  function onChange() {
    if (state.dead) return;
    const active = Extractor.findActiveMessage(document);
    if (!active) {
      if (state.currentKey) {
        state.currentKey = null;
        state.report = null;
        state.body = null;
        highlighter.clear();
        state.retries = 0;
        if (panel) panel.hide();
        send({ type: 'MG_EMAIL_CLOSED' });
      }
      return;
    }
    const key = active.key || `anon:${active.body.textContent.length}`;
    if (key === state.currentKey) {
      // the site re-rendered the same message: put our marks back
      state.body = active.body;
      if (state.report && highlighter.isStale(active.body)) applyHighlights();
      return;
    }
    state.currentKey = key;
    state.retries = 0;
    state.report = null;
    state.payload = null;
    state.body = null;
    highlighter.clear();
    if (!state.config.showPanel) { if (state.config.autoScan) scan('auto'); return; }
    if (state.config.autoScan) scan('auto');
    else if (panel) panel.showReady();
  }

  /* ---------- messages from the service worker / popup ---------- */
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || !msg) return false;
    switch (msg.type) {
      case 'MG_SCAN_NOW':
        scan('manual').then((r) => sendResponse(r));
        return true;
      case 'MG_REPORT_UPDATED':
        if (state.report && msg.report && msg.report.id === state.report.id) {
          state.report = msg.report;
          if (state.config.showPanel && panel) panel.setReport(msg.report);
          applyHighlights();
        }
        return false;
      case 'MG_CONFIG_CHANGED':
        state.config = { ...state.config, ...msg.config };
        if (!state.config.showPanel && panel) panel.hide();
        else if (state.config.showPanel && state.report && panel) panel.setReport(state.report);
        applyHighlights();
        return false;
      default:
        return false;
    }
  });

  async function init() {
    const res = await send({ type: 'MG_GET_CONFIG' });
    if (res?.ok) state.config = { ...state.config, ...res.config };
    panel = Panel.create({ onScan: () => scan('manual'), onHide: () => {}, onHash: hashAttachments, onTrace: (index) => (state.report ? send({ type: 'MG_TRACE_REDIRECT', reportId: state.report.id, index }) : null) });
    panel.mount();
    observer = Observer.create({ onChange });
    observer.start();
  }

  init();
})(globalThis);
