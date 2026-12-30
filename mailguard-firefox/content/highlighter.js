/**
 * MailGuardHighlighter - "highlighter pen" marks on dangerous links and text.
 *
 *   links : the <a> gets a data-mg-hl attribute; ui/highlight.css paints it
 *   text  : CSS Custom Highlight API (CSS.highlights + Range). Nothing is
 *           inserted into, moved in or removed from the email's DOM.
 *
 * Only styling changes. The email is never rewritten, sent, replied to or
 * deleted, links are not disabled or rewritten, and nothing here leaves the
 * page. Marks are driven by the analysis report: a link is marked only if the
 * engine found evidence against it, and text is marked only where a content
 * finding matched that exact phrase.
 *
 * Levels (same thresholds as the score): moderate = yellow, high = orange,
 * critical = red/pink. Which of them are marked is a user setting.
 */
(function (root) {
  'use strict';

  const LEVEL_ORDER = ['moderate', 'high', 'critical'];
  const MAX_TEXT_MARKS = 30;
  const ATTR = 'data-mg-hl';

  /** FNV-1a 32-bit; identical to highlightKey() in analyzer/engine.js. */
  function hlKey(href) {
    let h = 0x811c9dc5;
    const s = String(href || '').toLowerCase();
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h.toString(16).padStart(8, '0');
  }

  // mirrors analyzer/sanitize.js stripInvisible (control chars -> space, bidi + zero-width removed)
  const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
  const INVISIBLE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\u00AD\u034F\u200B-\u200D\u2060-\u2064\uFEFF]/g;
  const strip = (s) => String(s || '').replace(CONTROL, ' ').replace(INVISIBLE, '');

  const supportsText = () => typeof root.CSS !== 'undefined' && !!root.CSS.highlights && typeof root.Highlight === 'function';

  /** Anchors in the message body with the key the engine uses for them. */
  function anchorsOf(body) {
    const out = [];
    const unwrap = root.MailGuardDom && root.MailGuardDom.unwrapRedirect;
    for (const a of body.querySelectorAll('a[href]')) {
      const raw = (a.getAttribute('href') || '').trim();
      if (!raw || raw.startsWith('#') || /^(?:mailto|tel|sms|cid|javascript|data|vbscript):/i.test(raw)) continue;
      const href = unwrap ? unwrap(raw).href : raw;
      let u;
      try { u = new URL(strip(href).trim()); } catch { continue; }
      if (!/^https?:$/.test(u.protocol)) continue;
      out.push({ el: a, key: hlKey(u.href) });
      if (out.length >= 400) break;
    }
    return out;
  }

  /** Normalised text of `body` with an offset map back to DOM text nodes. */
  function textIndex(body) {
    const doc = body.ownerDocument;
    const walker = doc.createTreeWalker(body, 4);
    let text = '';
    const map = []; // map[i] = [node, offsetInNode] for normalised char i
    let lastSpace = true;
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const p = n.parentElement;
      if (p && /^(?:SCRIPT|STYLE|NOSCRIPT|TEMPLATE)$/.test(p.tagName)) continue;
      const v = n.nodeValue || '';
      for (let i = 0; i < v.length; i++) {
        const c = v[i];
        if (/\s/.test(c)) {
          if (lastSpace) continue;
          text += ' '; map.push([n, i]); lastSpace = true;
        } else {
          text += c.toLowerCase().length === 1 ? c.toLowerCase() : c; map.push([n, i]); lastSpace = false;
        }
      }
    }
    return { text, map };
  }

  function rangeFor(doc, idx, start, len) {
    const a = idx.map[start];
    const b = idx.map[start + len - 1];
    if (!a || !b) return null;
    try {
      const r = doc.createRange();
      r.setStart(a[0], a[1]);
      r.setEnd(b[0], b[1] + 1);
      return r;
    } catch { return null; }
  }

  function create() {
    let marked = [];        // anchors we tagged
    let textNames = [];     // CSS.highlights names we registered
    let lastBody = null;

    function clear() {
      for (const el of marked) { try { el.removeAttribute(ATTR); } catch { /* detached */ } }
      marked = [];
      if (supportsText()) for (const n of textNames) { try { root.CSS.highlights.delete(n); } catch { /* ignore */ } }
      textNames = [];
    }

    /**
     * @param {Element} body message body element
     * @param {object} report public report (urls[].hlKey/level, findings[].marks, risk.level)
     * @param {{enabled:boolean, levels:string[]}} cfg
     * @returns {{links:number, text:number, supportedText:boolean}}
     */
    function apply(body, report, cfg) {
      clear();
      lastBody = body;
      const info = { links: 0, text: 0, supportedText: supportsText() };
      if (!body || !report || !cfg || !cfg.enabled) return info;
      const levels = new Set((cfg.levels || []).filter((l) => LEVEL_ORDER.includes(l)));
      if (!levels.size) return info;

      /* ---- links ---- */
      const byKey = new Map();
      for (const u of report.urls || []) {
        if (!u.hlKey || !levels.has(u.level)) continue;
        const prev = byKey.get(u.hlKey);
        if (!prev || LEVEL_ORDER.indexOf(u.level) > LEVEL_ORDER.indexOf(prev)) byKey.set(u.hlKey, u.level);
      }
      for (const { el, key } of anchorsOf(body)) {
        const lvl = byKey.get(key);
        if (!lvl) continue;
        el.setAttribute(ATTR, lvl);
        marked.push(el);
        info.links++;
      }

      /* ---- text: exact phrases that content findings matched ---- */
      const emailLevel = String(report.risk?.level || '').toLowerCase();
      if (supportsText() && levels.has(emailLevel)) {
        const phrases = [];
        for (const f of report.findings || []) {
          if (f.category !== 'content') continue;
          for (const m of f.marks || []) {
            const p = String(m).toLowerCase().replace(/\s+/g, ' ').trim();
            if (p.length >= 3 && !phrases.includes(p)) phrases.push(p);
          }
        }
        if (phrases.length) {
          const idx = textIndex(body);
          const ranges = [];
          for (const p of phrases) {
            let from = 0;
            for (let k = 0; k < 3 && ranges.length < MAX_TEXT_MARKS; k++) {
              const at = idx.text.indexOf(p, from);
              if (at === -1) break;
              const r = rangeFor(body.ownerDocument, idx, at, p.length);
              if (r) ranges.push(r);
              from = at + p.length;
            }
          }
          if (ranges.length) {
            const name = `mg-text-${emailLevel}`;
            root.CSS.highlights.set(name, new root.Highlight(...ranges));
            textNames.push(name);
            info.text = ranges.length;
          }
        }
      }
      return info;
    }

    /** True when Gmail/Outlook re-rendered and our marks (or the body) are gone. */
    function isStale(body) {
      if (!lastBody || lastBody !== body || !body.isConnected) return true;
      return marked.some((el) => !el.isConnected || !el.hasAttribute(ATTR));
    }

    return { apply, clear, isStale };
  }

  root.MailGuardHighlighter = Object.freeze({ create, hlKey, anchorsOf, LEVEL_ORDER });
})(globalThis);
