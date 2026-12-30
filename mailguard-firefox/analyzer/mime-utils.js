/**
 * MIME / RFC 5322 helpers: header parsing, RFC 2047 encoded-words, address
 * lists, RFC 2231 parameters, quoted-printable and base64 decoding.
 * Pure functions - no DOM, no network.
 */

const LABEL_FALLBACKS = { 'us-ascii': 'utf-8', ascii: 'utf-8', 'ks_c_5601-1987': 'euc-kr', 'iso-8859-8-i': 'iso-8859-8' };

export function decodeBytes(bytes, charset = 'utf-8') {
  const label = String(charset || 'utf-8').trim().toLowerCase().replace(/^"|"$/g, '');
  const candidates = [LABEL_FALLBACKS[label] || label, 'utf-8'];
  for (const c of candidates) {
    try {
      return new TextDecoder(c, { fatal: false }).decode(bytes);
    } catch {
      /* try next */
    }
  }
  return '';
}

export function base64ToBytes(b64) {
  const clean = String(b64).replace(/[^A-Za-z0-9+/=_-]/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array(0);
  }
}

export function quotedPrintableToBytes(str, qEncodingWord = false) {
  let s = String(str);
  if (qEncodingWord) s = s.replace(/_/g, ' ');
  else s = s.replace(/=\n/g, '');
  const bytes = [];
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '=' && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) {
      bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const code = s.charCodeAt(i);
      if (code < 128) bytes.push(code);
      else for (const b of new TextEncoder().encode(ch)) bytes.push(b);
    }
  }
  return Uint8Array.from(bytes);
}

/** Decode RFC 2047 encoded-words: =?UTF-8?B?...?= / =?ISO-8859-1?Q?...?= */
export function decodeMimeWords(input) {
  const s = String(input ?? '').replace(/(\?=)\s+(=\?)/g, '$1$2');
  return s.replace(/=\?([\w.:-]+?)(?:\*[\w-]+)?\?([bBqQ])\?([^?]*)\?=/g, (_, charset, enc, text) => {
    const bytes = enc.toLowerCase() === 'b' ? base64ToBytes(text) : quotedPrintableToBytes(text, true);
    return decodeBytes(bytes, charset);
  });
}

/**
 * Parse a header block into an ordered list (top = newest, as in the message).
 * @returns {{list: {name:string, lname:string, value:string}[], get(name):string|undefined, getAll(name):string[]}}
 */
export function parseHeaderBlock(block) {
  const text = String(block ?? '').replace(/\r\n?/g, '\n');
  const lines = text.split('\n');
  const list = [];
  let cur = null;
  for (const line of lines) {
    if (/^[ \t]/.test(line) && cur) {
      cur.value += ' ' + line.trim();
    } else {
      const m = line.match(/^([!-9;-~]+):[ \t]*(.*)$/);
      if (m) {
        cur = { name: m[1], lname: m[1].toLowerCase(), value: m[2].trim() };
        list.push(cur);
      } else if (line.trim() === '') {
        if (list.length) break;
      } else {
        cur = null;
      }
    }
  }
  return {
    list,
    get: (name) => list.find((h) => h.lname === name.toLowerCase())?.value,
    getAll: (name) => list.filter((h) => h.lname === name.toLowerCase()).map((h) => h.value),
  };
}

/** Split a raw message into [headerBlock, body]. */
export function splitMessage(raw) {
  const text = String(raw ?? '').replace(/\r\n?/g, '\n');
  const idx = text.indexOf('\n\n');
  if (idx === -1) return [text, ''];
  return [text.slice(0, idx), text.slice(idx + 2)];
}

/* ------------------------------ addresses ------------------------------ */

const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+$/;

export function isValidEmail(addr) {
  const s = String(addr ?? '').trim();
  if (s.length > 254 || !EMAIL_RE.test(s)) return false;
  const domain = s.split('@').pop();
  return /^(?:\[[0-9a-fA-F:.]+\]|[^\s.][^\s]*\.[^\s.]+|[^\s.]+)$/.test(domain) && !domain.includes('..');
}

function splitTopLevel(str, sepChar = ',') {
  const parts = [];
  let depthAngle = 0;
  let depthParen = 0;
  let inQuote = false;
  let cur = '';
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (inQuote) {
      cur += ch;
      if (ch === '\\') { cur += str[++i] ?? ''; } else if (ch === '"') inQuote = false;
      continue;
    }
    if (ch === '"') { inQuote = true; cur += ch; continue; }
    if (ch === '<') depthAngle++;
    else if (ch === '>') depthAngle = Math.max(0, depthAngle - 1);
    else if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    if (ch === sepChar && !depthAngle && !depthParen) { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts;
}

/**
 * Parse an address header into [{name, email}] (email lower-cased, name decoded).
 * Malformed entries are returned with email '' so callers can flag them.
 */
export function parseAddressList(value) {
  const out = [];
  for (const rawPart of splitTopLevel(String(value ?? ''))) {
    const part = rawPart.trim();
    if (!part) continue;
    let name = '';
    let email = '';
    const angle = part.match(/<([^<>]*)>\s*$/) || part.match(/<([^<>]*)>/);
    if (angle) {
      email = angle[1].trim();
      name = part.replace(angle[0], '').trim();
    } else {
      const comment = part.match(/\(([^)]*)\)/);
      const bare = part.replace(/\([^)]*\)/g, '').trim();
      email = bare;
      if (comment) name = comment[1];
    }
    name = name.replace(/^"(.*)"$/s, '$1').replace(/\\(.)/g, '$1').trim();
    name = decodeMimeWords(name);
    email = email.replace(/^mailto:/i, '').trim().toLowerCase();
    // route addresses / stray quotes
    email = email.replace(/^"(.*)"$/, '$1');
    out.push({ name, email: isValidEmail(email) ? email : '', raw: email });
  }
  return out;
}

export function emailDomain(email) {
  const m = String(email ?? '').toLowerCase().match(/@([^@]+)$/);
  return m ? m[1].replace(/^\[|\]$/g, '') : '';
}

/* ------------------------------ parameters ------------------------------ */

/**
 * Parse "type/subtype; param=value; ..." incl. RFC 2231 (filename*=utf-8''...,
 * filename*0=..; filename*1=..).
 */
export function parseStructured(value) {
  const str = String(value ?? '');
  const pieces = splitTopLevel(str, ';');
  const main = (pieces.shift() || '').trim().toLowerCase();
  const raw = {};
  const cont = {};
  for (const p of pieces) {
    const eq = p.indexOf('=');
    if (eq < 0) continue;
    let key = p.slice(0, eq).trim().toLowerCase();
    let val = p.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1).replace(/\\(.)/g, '$1');
    const m = key.match(/^([^*]+)\*(\d+)?(\*)?$/);
    if (m) {
      const base = m[1];
      const idx = m[2] ? parseInt(m[2], 10) : 0;
      (cont[base] ||= []).push({ idx, val, encoded: !!m[3] || (!m[2] && key.endsWith('*')) });
    } else {
      raw[key] = val;
    }
  }
  const params = { ...raw };
  for (const [base, parts] of Object.entries(cont)) {
    parts.sort((a, b) => a.idx - b.idx);
    let charset = 'utf-8';
    let joined = '';
    parts.forEach((part, i) => {
      let v = part.val;
      if (i === 0 && part.encoded) {
        const mm = v.match(/^([^']*)'[^']*'(.*)$/);
        if (mm) { charset = mm[1] || 'utf-8'; v = mm[2]; }
      }
      // keep everything percent-encoded so we can decode as one byte sequence
      joined += part.encoded ? v : new TextEncoder().encode(v).reduce((s, b) => s + '%' + b.toString(16).padStart(2, '0'), '');
    });
    const bytes = [];
    for (let i = 0; i < joined.length; i++) {
      if (joined[i] === '%' && /^[0-9a-fA-F]{2}$/.test(joined.slice(i + 1, i + 3))) {
        bytes.push(parseInt(joined.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        for (const b of new TextEncoder().encode(joined[i])) bytes.push(b);
      }
    }
    params[base] = decodeBytes(Uint8Array.from(bytes), charset);
  }
  for (const k of Object.keys(params)) params[k] = decodeMimeWords(params[k]);
  return { value: main, params };
}
