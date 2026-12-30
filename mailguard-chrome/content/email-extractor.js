/**
 * MailGuardExtractor - email extraction for Gmail and other webmail (read-only).
 *
 * The Gmail adapter lives in this file; Outlook, Yahoo, Zoho and the generic
 * heuristics for corporate webmail live in site-adapters.js (MailGuardSites).
 * `adapterFor(doc)` picks the adapter for the current page.
 *
 * Gmail's class names (a3s, gD, hP ...) are obfuscated and change over time,
 * so every lookup is a ranked LIST of strategies: stable attributes first
 * (data-message-id, email=, data-thread-perm-id, download_url), generic
 * structural fallbacks last. Each field degrades independently - a missing
 * subject never prevents analysing the body.
 *
 * Nothing here modifies the page, sends or opens email, or opens attachments.
 */
(function (root) {
  'use strict';

  const SEL = {
    main: ['[role="main"]', 'div[role="main"]'],
    message: ['[data-message-id]', '[data-legacy-message-id]'],
    body: ['div.a3s.aiL', 'div.a3s', '[data-message-id] [dir="ltr"]'],
    sender: ['span.gD[email]', 'span[email][name]', '[data-hovercard-id][email]', 'span[email]', '[email]'],
    subject: ['h2[data-thread-perm-id]', 'h2.hP', '[role="main"] h2'],
    date: ['span.g3[title]', 'span[title][class~="g3"]', '[role="gridcell"] span[title]'],
    attachment: ['[download_url]', 'span.aZo', 'div.aQH span.aV3'],
  };

  const first = (scope, list) => {
    for (const s of list) {
      try {
        const el = scope.querySelector(s);
        if (el) return el;
      } catch { /* invalid selector in this engine */ }
    }
    return null;
  };

  const all = (scope, list) => {
    for (const s of list) {
      try {
        const els = scope.querySelectorAll(s);
        if (els.length) return [...els];
      } catch { /* ignore */ }
    }
    return [];
  };

  const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim();

  function getMain(doc) {
    return first(doc, SEL.main);
  }

  /** Does this container hold an expanded (readable) message body? */
  function bodyOf(container) {
    const b = first(container, SEL.body);
    return b && norm(b.textContent).length > 0 ? b : null;
  }

  /** All expanded messages currently in the DOM. */
  function listMessages(doc) {
    const main = getMain(doc) || doc.body || doc;
    const seen = new Set();
    const out = [];
    for (const c of all(main, SEL.message)) {
      const body = bodyOf(c);
      if (!body || seen.has(body)) continue;
      seen.add(body);
      out.push({ container: c, body });
    }
    if (!out.length) {
      // fallback: body blocks without data-message-id wrappers
      for (const body of main.querySelectorAll('div.a3s')) {
        if (!norm(body.textContent) || seen.has(body)) continue;
        let c = body;
        for (let i = 0; i < 8 && c.parentElement; i++) {
          c = c.parentElement;
          if (first(c, SEL.sender)) break;
        }
        seen.add(body);
        out.push({ container: c, body });
      }
    }
    return out;
  }

  function visibleArea(el, view) {
    const r = el.getBoundingClientRect();
    const h = Math.max(0, Math.min(r.bottom, view.innerHeight) - Math.max(r.top, 0));
    const w = Math.max(0, Math.min(r.right, view.innerWidth) - Math.max(r.left, 0));
    return h * w;
  }

  /** The message the user is reading: most visible expanded message, else the last one. */
  function findActiveMessage(doc, adapter) {
    adapter = adapter || adapterFor(doc);
    const view = doc.defaultView;
    const msgs = adapter.listMessages(doc);
    if (!msgs.length) return null;
    let best = msgs[msgs.length - 1];
    if (view && msgs.length > 1) {
      let bestArea = -1;
      for (const m of msgs) {
        const a = visibleArea(adapter.id === 'gmail' ? m.container : m.body, view);
        if (a > bestArea) { bestArea = a; best = m; }
      }
    }
    return { ...best, key: adapter.messageKey(best.container, best.body), adapter };
  }

  function messageKey(container) {
    const id = container.getAttribute('data-message-id') || container.getAttribute('data-legacy-message-id') || '';
    return id ? id.replace(/^#/, '') : null;
  }

  function extractSender(container) {
    const el = first(container, SEL.sender);
    if (el) {
      const email = (el.getAttribute('email') || el.getAttribute('data-hovercard-id') || '').trim().toLowerCase();
      const name = norm(el.getAttribute('name') || el.textContent);
      if (email) return { name: name === email ? '' : name, email };
    }
    // fallback: "Name <addr@host>" in the header text
    const m = norm(container.textContent.slice(0, 600)).match(/([^<>@]{0,80})<([^<>\s@]+@[^<>\s]+)>/);
    return m ? { name: norm(m[1]), email: m[2].toLowerCase() } : { name: '', email: '' };
  }

  function extractSubject(doc, container) {
    const el = first(doc.querySelector('[role="main"]') || doc, SEL.subject) || first(container, ['h2']);
    if (el && norm(el.textContent)) return norm(el.textContent);
    return norm(String(doc.title || '').replace(/\s+-\s+[^-]*@[^-]*\s+-\s+Gmail\s*$/i, '').replace(/\s+-\s+Gmail\s*$/i, ''));
  }

  function extractDate(container) {
    const el = first(container, SEL.date);
    return el ? norm(el.getAttribute('title') || el.textContent) : '';
  }

  /** Metadata only - names/types/sizes. Attachments are never fetched or opened. */
  function extractAttachments(container) {
    const out = [];
    const seen = new Set();
    for (const el of container.querySelectorAll('[download_url]')) {
      // Gmail format: "mime/type:filename.ext:https://mail.google.com/..."
      const raw = el.getAttribute('download_url') || '';
      const m = raw.match(/^([^:]+):(.*?):(https?:\/\/.*)$/s);
      const mime = m ? m[1] : '';
      const name = norm(m ? m[2] : (el.getAttribute('aria-label') || el.textContent));
      if (!name || seen.has(name)) continue;
      seen.add(name);
      out.push({ name, mime, size: null });
    }
    if (!out.length) {
      for (const el of container.querySelectorAll('span.aZo, div.aQH span.aV3')) {
        const name = norm(el.getAttribute('data-tooltip') || el.getAttribute('aria-label') || el.textContent).replace(/^(?:Attachment|Lampiran):\s*/i, '');
        if (!name || seen.has(name)) continue;
        seen.add(name);
        out.push({ name, mime: '', size: null });
      }
    }
    return out.slice(0, 100);
  }

  /**
   * Download sources of the open message's attachments, for the on-demand hash
   * feature only. Never sent anywhere: kept inside the content script. Only
   * https://mail.google.com/ URLs are accepted.
   */
  function attachmentSources(container) {
    const out = [];
    for (const el of container.querySelectorAll('[download_url]')) {
      const m = (el.getAttribute('download_url') || '').match(/^([^:]+):(.*?):(https?:\/\/.*)$/s);
      if (!m) continue;
      let u;
      try { u = new URL(m[3]); } catch { continue; }
      if (u.protocol !== 'https:' || u.hostname !== 'mail.google.com') continue;
      out.push({ name: norm(m[2]), url: u.href });
    }
    return out.slice(0, 20);
  }

  /* ------------------------------ raw headers (optional) ------------------------------ */

  function permMsgId(key) {
    if (!key) return null;
    if (/^msg-[a-z]:\d+$/i.test(key)) return key;
    if (/^[0-9a-f]{8,20}$/i.test(key)) {
      try { return 'msg-f:' + BigInt('0x' + key).toString(); } catch { return null; }
    }
    return null;
  }

  function headerBlockFrom(text) {
    const t = String(text || '').replace(/\r\n?/g, '\n');
    const idx = t.indexOf('\n\n');
    const block = (idx === -1 ? t : t.slice(0, idx)).slice(0, 200000);
    const hasFrom = /^From:/im.test(block);
    const hasTrace = /^(?:Received|Authentication-Results|Message-ID|Return-Path):/im.test(block);
    return hasFrom && hasTrace ? block : null;
  }

  /**
   * Best-effort: read the message's header block from Gmail's own "Show
   * original" endpoint (same origin, user's own session, nothing leaves
   * Gmail). Only the HEADER block is kept and forwarded for analysis.
   * Returns null if unavailable - the analysis then runs without
   * authentication data and says so.
   */
  async function fetchRawHeaders(key, win) {
    const id = permMsgId(key);
    if (!id || !win || win.location.origin !== 'https://mail.google.com') return null;
    const u = (win.location.pathname.match(/\/mail\/u\/(\d+)/) || [])[1] || '0';
    const url = `${win.location.origin}/mail/u/${u}/?view=om&permmsgid=${encodeURIComponent(id)}`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const resp = await win.fetch(url, { credentials: 'same-origin', cache: 'no-store', referrerPolicy: 'no-referrer', signal: ctrl.signal });
      if (!resp.ok) return null;
      const type = resp.headers.get('content-type') || '';
      let text = (await resp.text()).slice(0, 400000);
      let block = headerBlockFrom(text);
      if (!block && /html/i.test(type)) {
        const doc = new win.DOMParser().parseFromString(text, 'text/html'); // inert document
        const pre = doc.querySelector('pre');
        block = headerBlockFrom(pre ? pre.textContent : '');
      }
      return block;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  /* ------------------------------ adapters ------------------------------ */

  const gmail = {
    id: 'gmail',
    name: 'Gmail',
    listMessages,
    messageKey: (container) => messageKey(container),
    sender: (container) => extractSender(container),
    subject: (doc, container) => extractSubject(doc, container),
    date: (container) => extractDate(container),
    attachments: (container) => extractAttachments(container),
    attachmentSources: (container) => attachmentSources(container),
    fetchHeaders: (key, win) => fetchRawHeaders(key, win),
  };

  /** Which adapter reads this page: by host, then by Gmail DOM markers, then generic heuristics. */
  function adapterFor(doc) {
    const host = (doc.location && doc.location.hostname) || '';
    if (host === 'mail.google.com') return gmail;
    const Sites = root.MailGuardSites;
    const site = Sites && Sites.byHost(host);
    if (site) return site;
    if (gmail.listMessages(doc).length) return gmail;
    return Sites ? Sites.generic : gmail;
  }

  /* ------------------------------ public ------------------------------ */

  function isThreadView(doc) {
    const a = adapterFor(doc);
    return a.listMessages(doc).length > 0;
  }

  /**
   * Extract the active email into the analysis payload.
   * @returns {Promise<{ok:true,payload:object}|{ok:false,error:string}>}
   */
  async function extract(doc, { fetchHeaders = true } = {}) {
    const adapter = adapterFor(doc);
    const active = findActiveMessage(doc, adapter);
    if (!active) return { ok: false, error: 'no-email-open' };
    const dom = root.MailGuardDom.extractFromElement(active.body);
    if (!dom.text && !dom.links.length) return { ok: false, error: 'empty-body' };
    const sender = adapter.sender(active.container, active.body);
    const rawHeaders = fetchHeaders ? await adapter.fetchHeaders(active.key, doc.defaultView) : null;
    return {
      ok: true,
      adapter: adapter.id,
      body: active.body,
      payload: {
        source: `${adapter.id}-dom${rawHeaders ? '+headers' : ''}`,
        messageKey: active.key,
        from: sender,
        replyTo: [],
        returnPath: null,
        subject: adapter.subject(doc, active.container),
        date: adapter.date(active.container, active.body),
        text: dom.text,
        links: dom.links,
        htmlFlags: dom.htmlFlags,
        attachments: adapter.attachments(active.container),
        rawHeaders,
      },
    };
  }

  /** Attachment download sources for hashing (Gmail only; other sites return []). */
  function sourcesFor(container) {
    return adapterFor(container.ownerDocument).attachmentSources(container);
  }

  root.MailGuardExtractor = Object.freeze({ adapterFor, isThreadView, findActiveMessage, listMessages, extract, extractSender, extractAttachments, attachmentSources, sourcesFor, extractSubject, permMsgId, headerBlockFrom });
})(globalThis);
