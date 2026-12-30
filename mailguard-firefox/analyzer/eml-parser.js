/**
 * RFC 5322 / MIME (.eml) parser. Used by the dashboard "Analyze raw email"
 * tool and by the test-suite. It decodes text parts and collects attachment
 * metadata (name, MIME type, size). Attachment bytes are never opened or
 * executed; with {keepData:true} the base64 body is handed to the hasher only.
 */

import {
  parseHeaderBlock, splitMessage, parseAddressList, parseStructured, decodeMimeWords,
  base64ToBytes, quotedPrintableToBytes, decodeBytes,
} from './mime-utils.js';

const MAX_PARTS = 200;
const MAX_DEPTH = 10;
const MAX_TEXT_BYTES = 2 * 1024 * 1024;

function decodeBody(body, cte) {
  const enc = String(cte || '7bit').trim().toLowerCase();
  if (enc === 'base64') return base64ToBytes(body);
  if (enc === 'quoted-printable') return quotedPrintableToBytes(body);
  return new TextEncoder().encode(body);
}

function approxDecodedSize(body, cte) {
  const enc = String(cte || '').trim().toLowerCase();
  if (enc === 'base64') {
    const clean = body.replace(/[^A-Za-z0-9+/]/g, '');
    return Math.floor((clean.length * 3) / 4);
  }
  return body.length;
}

function walk(headerBlock, body, state, depth) {
  if (depth > MAX_DEPTH || state.parts >= MAX_PARTS) return;
  state.parts++;
  const hdr = parseHeaderBlock(headerBlock);
  const ct = parseStructured(hdr.get('content-type') || 'text/plain; charset=us-ascii');
  const cd = parseStructured(hdr.get('content-disposition') || '');
  const cte = hdr.get('content-transfer-encoding') || '7bit';
  const type = ct.value || 'text/plain';

  if (type.startsWith('multipart/') && ct.params.boundary) {
    const boundary = ct.params.boundary;
    const segments = body.split(new RegExp(`^--${boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:--)?[ \\t]*$`, 'm'));
    for (const seg of segments.slice(1)) {
      if (!seg.trim()) continue;
      const trimmed = seg.replace(/^\n/, '');
      const [h, b] = splitMessage(trimmed.startsWith('\n') ? trimmed : trimmed);
      walk(h, b, state, depth + 1);
    }
    return;
  }

  const filename = cd.params.filename || ct.params.name || '';
  const isAttachmentDisposition = cd.value === 'attachment';
  const isText = type === 'text/plain' || type === 'text/html';
  const contentId = hdr.get('content-id');

  if (isText && !isAttachmentDisposition && !filename) {
    const bytes = decodeBody(body, cte).slice(0, MAX_TEXT_BYTES);
    const text = decodeBytes(bytes, ct.params.charset || 'utf-8');
    if (type === 'text/html') state.html += (state.html ? '\n' : '') + text;
    else state.text += (state.text ? '\n' : '') + text;
    return;
  }

  if (type === 'message/rfc822' && !filename) {
    state.attachments.push({ name: 'forwarded-message.eml', mime: type, size: body.length, disposition: cd.value || 'attachment' });
    return;
  }

  const inlineImage = cd.value === 'inline' && type.startsWith('image/') && contentId;
  if (inlineImage) {
    state.inlineImages++;
    return;
  }
  if (filename || isAttachmentDisposition) {
    state.attachments.push({
      name: filename || '(tanpa nama)',
      mime: type,
      size: approxDecodedSize(body, cte),
      disposition: cd.value || 'attachment',
      // Only kept when the caller opts in to hashing; the caller must delete it
      // (hashEmlAttachments does). Never opened, parsed or executed.
      ...(state.keepData && String(cte || '').trim().toLowerCase() === 'base64' ? { data: body } : {}),
    });
  }
}

/**
 * Parse a raw RFC 822 message.
 * @param {string} raw
 */
export function parseEml(raw, { keepData = false } = {}) {
  const [headerBlock, body] = splitMessage(raw);
  const hdr = parseHeaderBlock(headerBlock);
  const state = { text: '', html: '', attachments: [], parts: 0, inlineImages: 0, keepData };
  walk(headerBlock, body, state, 0);

  const from = parseAddressList(hdr.get('from') || '')[0] || { name: '', email: '', raw: '' };
  return {
    headerBlock,
    from,
    replyTo: parseAddressList(hdr.get('reply-to') || '').filter((a) => a.email || a.raw),
    returnPath: (hdr.get('return-path') || '').replace(/[<>]/g, '').trim().toLowerCase(),
    subject: decodeMimeWords(hdr.get('subject') || ''),
    date: hdr.get('date') || '',
    messageId: (hdr.get('message-id') || '').trim(),
    text: state.text,
    html: state.html,
    attachments: state.attachments,
    inlineImageCount: state.inlineImages,
  };
}

/**
 * Convert a parsed EML into the analysis payload accepted by the engine.
 * `features` must come from MailGuardDom.extractFromHtml(html) when an HTML
 * part exists (DOM is required, so this is done by the dashboard / tests).
 */
export function emlToPayload(parsed, features = null, source = 'pasted-eml') {
  const f = features || {};
  return {
    source,
    messageKey: parsed.messageId || null,
    from: { name: parsed.from.name, email: parsed.from.email || parsed.from.raw || '' },
    replyTo: parsed.replyTo.map((a) => ({ name: a.name, email: a.email || a.raw })),
    returnPath: parsed.returnPath || null,
    subject: parsed.subject,
    date: parsed.date,
    text: f.text || parsed.text || '',
    links: f.links || [],
    htmlFlags: f.htmlFlags || null,
    attachments: parsed.attachments,
    rawHeaders: parsed.headerBlock,
  };
}
