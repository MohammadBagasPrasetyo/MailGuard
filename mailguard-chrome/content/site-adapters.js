/**
 * MailGuardSites - read-only adapters for webmail other than Gmail.
 *
 * Every adapter answers the same questions about the page:
 *   listMessages(doc)  -> [{container, body}]  expanded messages in the DOM
 *   messageKey(c, b)   -> stable id for "which email is open"
 *   sender / subject / date / attachments
 *
 * Webmail class names are obfuscated and change between releases, so every
 * lookup is a ranked LIST of selectors (stable attributes and ARIA first,
 * structure last) and every field degrades independently: a missing subject
 * never blocks analysing the body.
 *
 * Honest limits: these selectors are best-effort and were exercised on
 * synthetic DOM fixtures, not on live Outlook / Yahoo / Zoho accounts. Unknown
 * corporate webmail (Roundcube, Zimbra, on-prem OWA, cPanel ...) is read with
 * a family of heuristics; when none match, MailGuard reports "no email open"
 * instead of guessing.
 *
 * Nothing here modifies the page, sends or opens email, fetches attachments or
 * leaves the content script. Attachment hashing from these sites is therefore
 * reported as "unavailable".
 */
(function (root) {
  'use strict';

  const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim();
  const EMAIL_RE = /[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/;
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);

  function qsa(scope, sel) {
    try { return [...scope.querySelectorAll(sel)]; } catch { return []; }
  }
  function first(scope, list) {
    for (const s of list) {
      try { const el = scope.querySelector(s); if (el) return el; } catch { /* selector unsupported */ }
    }
    return null;
  }
  function closestOf(el, list) {
    for (const s of list) {
      try { const c = el.closest(s); if (c) return c; } catch { /* ignore */ }
    }
    return null;
  }

  /** Text nodes of `container` that are NOT inside `body` (i.e. the message header area). */
  function headerText(container, body, limit = 1500) {
    const doc = container.ownerDocument;
    const walker = doc.createTreeWalker(container, 4 /* SHOW_TEXT */);
    let out = '';
    for (let n = walker.nextNode(); n && out.length < limit; n = walker.nextNode()) {
      if (body && body.contains(n)) continue;
      const p = n.parentElement;
      if (!p || SKIP_TAGS.has(p.tagName)) continue;
      const v = n.nodeValue;
      if (v && v.trim()) out += v.trim() + ' ';
    }
    return norm(out);
  }

  function emailFromEl(el) {
    for (const a of ['email', 'data-email', 'data-hovercard-id', 'title', 'aria-label', 'data-tooltip']) {
      const m = (el.getAttribute(a) || '').match(EMAIL_RE);
      if (m) return m[0].toLowerCase();
    }
    const href = el.getAttribute('href') || '';
    if (/^mailto:/i.test(href)) {
      const m = decodeURIComponent(href.slice(7).split('?')[0]).match(EMAIL_RE);
      if (m) return m[0].toLowerCase();
    }
    const m = (el.textContent || '').match(EMAIL_RE);
    return m ? m[0].toLowerCase() : '';
  }

  function nameNear(el, email) {
    let n = norm(el.getAttribute('name') || el.getAttribute('data-name') || '');
    if (!n) {
      const t = norm(el.textContent);
      n = t.replace(/<[^>]*>/g, '').replace(email, '').replace(/^from:?\s*/i, '').replace(/[<>()"]/g, '').trim();
    }
    return n.length > 80 || n.toLowerCase() === email ? '' : n;
  }

  /** Sender from header-area elements, then mailto: links, then "Name <addr>" header text. */
  function senderFrom(container, body, selectors) {
    const outside = (el) => !body || !body.contains(el);
    for (const sel of selectors || []) {
      for (const el of qsa(container, sel)) {
        if (!outside(el)) continue;
        const email = emailFromEl(el);
        if (email) return { name: nameNear(el, email), email };
      }
    }
    for (const el of qsa(container, 'a[href^="mailto:" i]')) {
      if (!outside(el)) continue;
      const email = emailFromEl(el);
      if (email) return { name: nameNear(el, email), email };
    }
    const head = headerText(container, body, 900);
    const m = head.match(/([^<>@]{0,80})<([^<>\s@]+@[^<>\s]+)>/);
    if (m) return { name: norm(m[1]).replace(/^from:?\s*/i, ''), email: m[2].toLowerCase() };
    const e = head.match(EMAIL_RE);
    return e ? { name: '', email: e[0].toLowerCase() } : { name: '', email: '' };
  }

  function fnv(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h.toString(16);
  }

  const KEY_ATTRS = ['data-convid', 'data-item-id', 'data-message-id', 'data-legacy-message-id', 'data-uid', 'data-mid', 'data-id'];

  function keyFor(adapterId, container, body) {
    for (let el = container, i = 0; el && i < 6; el = el.parentElement, i++) {
      for (const a of KEY_ATTRS) {
        const v = el.getAttribute && el.getAttribute(a);
        if (v && v.length < 300) return `${adapterId}:${v}`;
      }
    }
    // no stable id in the DOM: fingerprint of the visible text
    const t = norm(body.textContent);
    return `${adapterId}:h${fnv(t.slice(0, 400))}-${t.length}`;
  }

  function visibleText(el) { return norm(el.textContent); }

  function attachmentsFrom(container, selectors) {
    const out = [];
    const seen = new Set();
    for (const sel of selectors || []) {
      for (const el of qsa(container, sel)) {
        let name = norm(el.getAttribute('download') || el.getAttribute('data-filename') || el.getAttribute('title') || el.getAttribute('aria-label') || el.textContent);
        name = name.replace(/^(?:Attachment|Lampiran|Pièce jointe|Anhang):\s*/i, '').replace(/\s+\d+(?:[.,]\d+)?\s*[KMG]?B$/i, '');
        if (!name || name.length > 200 || seen.has(name)) continue;
        seen.add(name);
        out.push({ name, mime: '', size: null });
      }
      if (out.length) break;
    }
    return out.slice(0, 100);
  }

  /**
   * Build an adapter from a selector spec.
   * spec: {id, name, hosts?:RegExp, body:[sel], scope?:[sel], container?:[sel], sender?:[sel],
   *        subject?:[sel], date?:[sel], attachment?:[sel], minText?:number, titleStrip?:RegExp}
   */
  function build(spec) {
    const minText = spec.minText || 1;

    function findContainer(body) {
      if (spec.container) {
        const c = closestOf(body, spec.container);
        if (c) return c;
      }
      // walk up until a sender shows up in the header area (as far as <body>)
      let c = body;
      for (let i = 0; i < 9 && c.parentElement && c !== body.ownerDocument.body; i++) {
        c = c.parentElement;
        if (senderFrom(c, body, spec.sender).email) return c;
      }
      return c;
    }

    function listMessages(doc) {
      const scope = first(doc, spec.scope || []) || doc.body || doc;
      const out = [];
      for (const sel of spec.body) {
        for (const el of qsa(scope, sel)) {
          if (visibleText(el).length < minText) continue;
          if (out.some((o) => o.body === el || o.body.contains(el) || el.contains(o.body))) continue;
          out.push({ container: findContainer(el), body: el });
          if (out.length >= 30) break;
        }
        if (out.length) break; // first selector that yields messages wins
      }
      return out;
    }

    function subject(doc, container) {
      const scope = first(doc, spec.scope || []) || doc;
      const el = first(container, spec.subject || []) || first(scope, spec.subject || []);
      if (el && norm(el.textContent)) return norm(el.textContent).slice(0, 300);
      const h = first(container, ['h1', 'h2', '[role="heading"]']);
      if (h && norm(h.textContent).length > 2) return norm(h.textContent).slice(0, 300);
      const title = norm(doc.title);
      return spec.titleStrip ? norm(title.replace(spec.titleStrip, '')) : '';
    }

    return {
      id: spec.id,
      name: spec.name,
      hosts: spec.hosts || null,
      matchHost: (host) => !!spec.hosts && spec.hosts.test(host),
      listMessages,
      messageKey: (container, body) => keyFor(spec.id, container, body),
      sender: (container, body) => senderFrom(container, body, spec.sender),
      subject,
      date(container, body) {
        const el = first(container, spec.date || []) || [...qsa(container, 'time')].find((t) => !body.contains(t));
        if (!el) return '';
        return norm(el.getAttribute('datetime') || el.getAttribute('title') || el.getAttribute('aria-label') || el.textContent).slice(0, 80);
      },
      attachments: (container) => attachmentsFrom(container, spec.attachment),
      attachmentSources: () => [],            // other sites: never fetched
      fetchHeaders: async () => null,         // other sites: no raw-header endpoint is used
    };
  }

  /* ------------------------------ specs ------------------------------ */

  const outlook = build({
    id: 'outlook', name: 'Outlook / Microsoft 365',
    hosts: /(?:^|\.)(?:outlook\.office\.com|outlook\.office365\.com|outlook\.live\.com|outlook\.cloud\.microsoft)$/i,
    scope: ['[role="main"]'],
    body: ['[id^="UniqueMessageBody"]', 'div[aria-label="Message body" i]', 'div[aria-label*="message body" i]', '[data-app-section="ConversationContainer"] div.allowTextSelection', 'div.allowTextSelection[role="document"]', '[role="document"].allowTextSelection'],
    container: ['[data-convid]', '[data-app-section="ConversationContainer"]', '[id^="ReadingPaneContainerId"]', '[role="main"]'],
    sender: ['[data-testid="SenderPersona"]', '[id^="SenderPersona"]', '[aria-label^="From:" i]', '[title*="@"]', '[aria-label*="@"]'],
    subject: ['[data-testid="subject"]', '[id^="ReadingPaneSubject"]', 'div[role="heading"][aria-level="2"]', '[role="heading"][aria-level="1"]'],
    attachment: ['[role="listbox"][aria-label*="ttachment" i] [role="option"]', '[data-testid^="attachment" i]', '[aria-label*="ttachment" i] [title]'],
    titleStrip: /\s*[-|–]\s*(?:Outlook|Mail|Microsoft Outlook).*$/i,
  });

  const yahoo = build({
    id: 'yahoo', name: 'Yahoo Mail',
    hosts: /(?:^|\.)mail\.yahoo\.com$/i,
    body: ['[data-test-id="message-view-body-content"]', '[data-test-id="message-view-body"]', 'div.msg-body', 'div[class*="message-body" i]'],
    container: ['[data-test-id="message-view"]', '[data-test-id="message-group-view"]', 'article'],
    sender: ['[data-test-id="message-from"]', '[data-test-id="message-view-header-from"]', '[data-test-id*="from" i]', 'span[title*="@"]'],
    subject: ['[data-test-id="message-group-subject-text"]', '[data-test-id="message-subject"]', 'h1[data-test-id*="subject" i]', 'h1'],
    attachment: ['[data-test-id="attachment-name"]', '[data-test-id*="attachment" i] [title]'],
    titleStrip: /\s*[-|–]\s*Yahoo.*$/i,
  });

  const zoho = build({
    id: 'zoho', name: 'Zoho Mail',
    hosts: /(?:^|\.)mail\.zoho\.(?:com|eu|in|com\.au|jp|com\.cn|sa|ca)$/i,
    body: ['[id^="zm_msg_body"]', '.zmMailBody', '.zmbodyContent', '.msgbodyContent', '[class*="messageBody" i]', '[class*="mailBody" i]'],
    sender: ['[class*="fromName" i]', '.zmc-from [title]', '[title*="@"]'],
    subject: ['.zmc-subject', '.zmsubject', '[class*="mailSubject" i]', '[class*="msgSubject" i]'],
    attachment: ['[class*="attachment" i] [title]', '[class*="attachment" i] a'],
    titleStrip: /\s*[-|–]\s*Zoho.*$/i,
  });

  const roundcube = build({
    id: 'roundcube', name: 'Roundcube',
    body: ['#messagebody', 'div.message-htmlpart', '#message-htmlpart1', 'div.rcmBody'],
    sender: ['#message-header a.rcmContactAddress', '.header a.rcmContactAddress', 'a.rcmContactAddress', '#header-table a[href^="mailto:" i]'],
    subject: ['#message-header h2.subject', 'h2.subject', '#header-table .subject', '.subject'],
    attachment: ['#attachment-list a', 'ul.attachmentslist li a', '.attachmentslist a'],
    titleStrip: /\s*[-|–]\s*Roundcube.*$/i,
  });

  const zimbra = build({
    id: 'zimbra', name: 'Zimbra',
    body: ['.MsgBody', 'div.MsgBody-html', 'div.MsgBody-text', 'div[id*="MsgBody" i]'],
    sender: ['span.Object[title*="@"]', '[id*="from" i] span.Object', '.Object[id*="from" i]'],
    subject: ['.SubjectCol', 'td.Subject', '.Subject'],
    attachment: ['.attBubbleContainer a', '.AttachmentLink', 'a[class*="Attach" i]'],
    titleStrip: /\s*[-|–]\s*Zimbra.*$/i,
  });

  const owaOnPrem = build({
    id: 'owa', name: 'Outlook Web App (on-premises)',
    body: ['#divBody', 'div.rpHighlightAllClass.rpHighlightBodyClass', 'div.rpHighlightAllClass', 'div[role="document"][aria-label*="body" i]'],
    sender: ['#divHeaderTitle [title*="@"]', '.rpHighlightAllClass[title*="@"]', '[title*="@"]'],
    subject: ['#divSubject', '.rpHighlightSubjectClass', 'span[id*="Subject" i]'],
    attachment: ['[id*="ttachment" i] a', '.attachmentWell a', '[class*="attachment" i] a[title]'],
  });

  const heuristic = build({
    id: 'webmail', name: 'Webmail (generic)',
    body: ['[role="document"]', '[class*="message-body" i]', '[class*="mail-body" i]', '[class*="msg-body" i]', '[class*="messagebody" i]', '[class*="email-body" i]', '[class*="mail-content" i]', '[id*="messagebody" i]', '[id*="mailbody" i]'],
    sender: ['[class*="from" i] [title*="@"]', '[class*="sender" i] [title*="@"]', '[class*="sender" i]', '[title*="@"]', '[data-email]'],
    subject: ['[class*="subject" i]', '[id*="subject" i]'],
    attachment: ['a[download]', '[class*="attachment" i] a', '[class*="attachment" i] [title]'],
    minText: 15,
  });

  /**
   * Unknown host (the user opted in to this site): try each family in turn and
   * use the first one whose selectors find an expanded message.
   */
  const generic = (() => {
    const families = [roundcube, zimbra, owaOnPrem, outlook, yahoo, zoho, heuristic];
    let current = heuristic;
    return {
      id: 'webmail', name: 'Webmail (generic)', hosts: null,
      matchHost: () => false,
      listMessages(doc) {
        for (const f of families) {
          const msgs = f.listMessages(doc);
          if (msgs.length) { current = f; return msgs; }
        }
        return [];
      },
      messageKey: (c, b) => `${current.id}:${current.messageKey(c, b).split(':').slice(1).join(':')}`,
      sender: (c, b) => current.sender(c, b),
      subject: (d, c) => current.subject(d, c),
      date: (c, b) => current.date(c, b),
      attachments: (c) => current.attachments(c),
      attachmentSources: () => [],
      fetchHeaders: async () => null,
    };
  })();

  const KNOWN = [outlook, yahoo, zoho];

  /** Adapter for a hostname, or null when only the generic family applies. */
  function byHost(hostname) {
    const h = String(hostname || '').toLowerCase();
    return KNOWN.find((a) => a.matchHost(h)) || null;
  }

  root.MailGuardSites = Object.freeze({ byHost, generic, known: KNOWN, build, util: { qsa, first, norm, senderFrom, headerText, EMAIL_RE } });
})(globalThis);
