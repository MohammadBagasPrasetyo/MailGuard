/**
 * MailGuardDom - structural feature extraction from an email's DOM.
 *
 * Classic (non-module) script so it can run as a content script, inside the
 * dashboard (for pasted .eml) and in the Node test-suite (via jsdom). It only
 * READS the DOM: it never executes, renders, or modifies email content.
 * HTML from raw sources is parsed with DOMParser, which creates an inert
 * document (scripts do not run, resources are not loaded).
 *
 * Output (consumed by analyzer/engine.js):
 *   { text, links:[{href,text,hidden,wrapped}], htmlFlags:{...} }
 */
(function (root) {
  'use strict';

  const SKIP_TAGS = new Set(['script', 'style', 'noscript', 'template', 'head', 'title', 'link', 'meta']);
  const BLOCK_TAGS = new Set(['p', 'div', 'br', 'tr', 'li', 'ul', 'ol', 'table', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote', 'section', 'article', 'hr']);
  const QUOTE_SELECTOR = '.gmail_quote, blockquote.gmail_quote, .gmail_extra, .yj6qo';
  const WHITE = /^(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))$/i;
  const SENSITIVE_FIELD = /pass|pwd|\bpin\b|otp|cvv|cvc|card|ssn|iban|secret|security.?code|token/i;
  const MAX_LINKS = 300;
  const MAX_TEXT = 100000;
  const COMPUTED_BUDGET = 1500;

  const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim();

  function unwrapRedirect(href) {
    try {
      const u = new URL(href, 'https://mail.google.com/');
      if (/^(?:www\.)?google\.[a-z.]+$/i.test(u.hostname) && u.pathname === '/url') {
        const target = u.searchParams.get('q') || u.searchParams.get('url');
        if (target && /^https?:\/\//i.test(target)) return { href: target, wrapped: true };
      }
    } catch { /* keep original */ }
    return { href, wrapped: false };
  }

  function hasNonWhiteBackground(el, stopAt) {
    let cur = el;
    for (let i = 0; cur && i < 7; i++, cur = cur.parentElement) {
      const style = cur.getAttribute && cur.getAttribute('style') || '';
      const bg = style.match(/background(?:-color)?\s*:\s*([^;]+)/i);
      if (bg) {
        const v = bg[1].trim().split(/\s+/)[0];
        if (!WHITE.test(v) && !/^(?:transparent|inherit|none|initial)$/i.test(v)) return true;
      }
      const attr = cur.getAttribute && cur.getAttribute('bgcolor');
      if (attr && !WHITE.test(attr.trim())) return true;
      if (cur === stopAt) break;
    }
    return false;
  }

  function inlineHiddenReason(el, rootEl) {
    if (el.hasAttribute('hidden')) return 'hidden attribute';
    const style = el.getAttribute('style');
    if (!style) return null;
    if (/display\s*:\s*none/i.test(style)) return 'display:none';
    if (/visibility\s*:\s*hidden/i.test(style)) return 'visibility:hidden';
    if (/font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|!|$)/i.test(style)) return 'font-size:0';
    if (/(?:^|;)\s*opacity\s*:\s*0(?:\.0+)?\s*(?:;|!|$)/i.test(style)) return 'opacity:0';
    if (/(?:max-height|(?:^|;)\s*height)\s*:\s*0(?:px)?\s*(?:;|!|$)/i.test(style) && /overflow\s*:\s*hidden/i.test(style)) return 'zero height';
    if (/(?:text-indent|(?:^|;)\s*left|(?:^|;)\s*top|margin-left)\s*:\s*-\d{3,}/i.test(style)) return 'off-screen position';
    if (/mso-hide\s*:\s*all/i.test(style)) return 'mso-hide:all';
    const color = style.match(/(?:^|;)\s*color\s*:\s*([^;!]+)/i);
    if (color && WHITE.test(color[1].trim()) && !hasNonWhiteBackground(el, rootEl)) return 'white text on white background';
    return null;
  }

  function computedHiddenReason(el, view) {
    try {
      const cs = view.getComputedStyle(el);
      if (cs.display === 'none') return 'display:none (stylesheet)';
      if (cs.visibility === 'hidden') return 'visibility:hidden (stylesheet)';
      if (parseFloat(cs.fontSize) === 0) return 'font-size:0 (stylesheet)';
      if (cs.opacity === '0') return 'opacity:0 (stylesheet)';
    } catch { /* detached / unsupported */ }
    return null;
  }

  function isTinyImage(el) {
    const w = el.getAttribute('width');
    const h = el.getAttribute('height');
    const style = el.getAttribute('style') || '';
    const sw = style.match(/(?:^|;)\s*width\s*:\s*(\d+)px/i);
    const sh = style.match(/(?:^|;)\s*height\s*:\s*(\d+)px/i);
    const W = Number(w ?? (sw && sw[1]));
    const H = Number(h ?? (sh && sh[1]));
    return (Number.isFinite(W) && W <= 1) || (Number.isFinite(H) && H <= 1);
  }

  /**
   * @param {Element} rootEl
   * @param {{headEl?:Element|null}} [opts]
   */
  function extractFromElement(rootEl, opts) {
    opts = opts || {};
    const doc = rootEl.ownerDocument;
    const view = doc && doc.defaultView;
    const live = !!(view && rootEl.isConnected && typeof view.getComputedStyle === 'function');
    let budget = COMPUTED_BUDGET;

    const links = [];
    const linkSeen = new Set();
    const hiddenText = [];
    const forms = [];
    const parts = [];
    const flags = {
      iframes: 0, scripts: 0, objects: 0, eventHandlers: 0, svgScripts: 0,
      metaRefresh: null, baseHref: null, imageCount: 0, trackingPixels: 0, looseSecretInputs: 0,
    };

    // <meta refresh> / <base> live in <head> for parsed documents, or inline for fragments
    const scanHead = (scope) => {
      if (!scope) return;
      const m = scope.querySelector('meta[http-equiv="refresh" i]');
      if (m) {
        const mm = String(m.getAttribute('content') || '').match(/url\s*=\s*['"]?([^'"\s>]+)/i);
        flags.metaRefresh = mm ? mm[1] : '(no target)';
      }
      const b = scope.querySelector('base[href]');
      if (b) flags.baseHref = b.getAttribute('href');
    };
    scanHead(opts.headEl);
    scanHead(rootEl);

    function addLink(a, hidden) {
      if (links.length >= MAX_LINKS) return;
      const raw = (a.getAttribute('href') || '').trim();
      if (!raw || raw.startsWith('#') || /^(?:mailto|tel|sms|cid):/i.test(raw)) return;
      let text = norm(a.textContent);
      if (!text) {
        const img = a.querySelector && a.querySelector('img');
        text = img ? norm(img.getAttribute('alt') || img.getAttribute('title') || '[image]') : '';
      }
      let href = raw;
      let wrapped = false;
      if (!/^(?:javascript|data|vbscript):/i.test(raw)) ({ href, wrapped } = unwrapRedirect(raw));
      const key = href + '\u0000' + text.slice(0, 60);
      if (linkSeen.has(key)) return;
      linkSeen.add(key);
      links.push({ href: href.slice(0, 2048), text: text.slice(0, 300), hidden: !!hidden, wrapped });
    }

    function addForm(form) {
      const action = (form.getAttribute('action') || '').trim();
      const sensitive = [];
      let hasPassword = false;
      for (const input of form.querySelectorAll('input, textarea, select')) {
        const type = (input.getAttribute('type') || 'text').toLowerCase();
        if (type === 'password') hasPassword = true;
        const label = [input.getAttribute('name'), input.getAttribute('id'), input.getAttribute('placeholder'), input.getAttribute('autocomplete')].filter(Boolean).join(' ');
        if (type !== 'hidden' && type !== 'submit' && type !== 'button' && SENSITIVE_FIELD.test(label)) sensitive.push((input.getAttribute('name') || input.getAttribute('id') || type).slice(0, 40));
      }
      forms.push({
        action: action.slice(0, 2048), method: (form.getAttribute('method') || 'GET').toUpperCase(),
        hasPassword, external: /^(?:https?:)?\/\//i.test(action), sensitiveFields: [...new Set(sensitive)].slice(0, 6),
      });
    }

    function walk(el, hiddenAncestor) {
      const tag = el.tagName.toLowerCase();
      if (tag === 'script') { flags.scripts++; return; }
      if (SKIP_TAGS.has(tag)) return;
      if (el.matches && el.matches(QUOTE_SELECTOR)) return;

      for (const attr of el.attributes) if (attr.name.length > 2 && attr.name.charCodeAt(0) === 111 && attr.name.charCodeAt(1) === 110) { flags.eventHandlers++; break; }

      let hiddenReason = null;
      if (!hiddenAncestor) {
        hiddenReason = inlineHiddenReason(el, rootEl);
        if (!hiddenReason && live && budget > 0 && (el.hasAttribute('class') || el.hasAttribute('id'))) {
          let ownText = false;
          for (const n of el.childNodes) if (n.nodeType === 3 && n.nodeValue.trim()) { ownText = true; break; }
          if (ownText) { budget--; hiddenReason = computedHiddenReason(el, view); }
        }
        if (hiddenReason) {
          const t = norm(el.textContent);
          if (t) hiddenText.push({ reason: hiddenReason, text: t.slice(0, 400) });
        }
      }
      const isHidden = hiddenAncestor || !!hiddenReason;

      switch (tag) {
        case 'a': case 'area': addLink(el, isHidden); break;
        case 'form': addForm(el); break;
        case 'iframe': case 'frame': flags.iframes++; break;
        case 'object': case 'embed': flags.objects++; break;
        case 'img':
          if (isTinyImage(el)) flags.trackingPixels++; else flags.imageCount++;
          break;
        case 'svg': if (el.querySelector && el.querySelector('script')) flags.svgScripts++; break;
        case 'input':
          if ((el.getAttribute('type') || '').toLowerCase() === 'password' && !el.closest('form')) flags.looseSecretInputs++;
          break;
        case 'meta': case 'base': break;
        default:
      }

      const block = BLOCK_TAGS.has(tag);
      if (block && !isHidden) parts.push('\n');
      for (const node of el.childNodes) {
        if (node.nodeType === 3) {
          if (!isHidden) parts.push(node.nodeValue);
        } else if (node.nodeType === 1) {
          walk(node, isHidden);
        }
      }
      if (block && !isHidden) parts.push('\n');
    }

    walk(rootEl, false);

    let text = parts.join('').replace(/[ \t\f\v ]+/g, ' ').replace(/ ?\n ?/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
    if (text.length > MAX_TEXT) text = text.slice(0, MAX_TEXT);

    return {
      text,
      links,
      htmlFlags: {
        ...flags,
        hiddenText: hiddenText.slice(0, 20),
        forms: forms.slice(0, 10),
        visibleTextLength: text.replace(/\s/g, '').length,
        imageOnly: text.replace(/\s/g, '').length < 40 && flags.imageCount >= 1,
      },
    };
  }

  /** Parse an HTML string into an INERT document and extract features. */
  function extractFromHtml(html, opts) {
    opts = opts || {};
    const Parser = opts.DOMParser || root.DOMParser;
    if (!Parser) throw new Error('DOMParser is not available in this context');
    const doc = new Parser().parseFromString(String(html || '').slice(0, 2 * 1024 * 1024), 'text/html');
    return extractFromElement(doc.body || doc.documentElement, { headEl: doc.head });
  }

  root.MailGuardDom = Object.freeze({ extractFromElement, extractFromHtml, unwrapRedirect });
})(globalThis);
