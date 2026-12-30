/**
 * Domain / host utilities shared by the sender, URL and content analyzers.
 *
 * NOTE: no Public Suffix List is bundled (keeps the extension small and
 * offline). getRegistrableDomain() uses a curated list of multi-part public
 * suffixes plus "private suffixes" (free hosting platforms where every
 * customer gets a subdomain). It is an approximation, which is documented in
 * the README.
 */

import { hostToUnicode } from './punycode.js';

export const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au',
  'co.nz', 'org.nz', 'net.nz', 'govt.nz', 'ac.nz',
  'co.id', 'or.id', 'go.id', 'ac.id', 'sch.id', 'web.id', 'my.id', 'biz.id', 'net.id', 'mil.id', 'desa.id', 'ponpes.id',
  'com.sg', 'edu.sg', 'gov.sg', 'org.sg', 'net.sg', 'per.sg',
  'com.my', 'org.my', 'gov.my', 'edu.my', 'net.my',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'firm.in', 'gen.in', 'ind.in',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.kr', 'or.kr', 'go.kr', 'ac.kr',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.hk', 'org.hk', 'gov.hk', 'edu.hk', 'net.hk',
  'com.tw', 'org.tw', 'gov.tw', 'edu.tw', 'net.tw',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'com.ar', 'gob.ar', 'org.ar',
  'co.za', 'org.za', 'gov.za', 'ac.za', 'net.za',
  'com.tr', 'org.tr', 'gov.tr', 'edu.tr', 'net.tr',
  'com.ph', 'org.ph', 'gov.ph', 'edu.ph', 'net.ph',
  'com.vn', 'net.vn', 'org.vn', 'gov.vn', 'edu.vn',
  'co.th', 'or.th', 'go.th', 'ac.th', 'in.th',
  'com.pk', 'org.pk', 'gov.pk', 'edu.pk',
  'com.bd', 'org.bd', 'gov.bd', 'edu.bd',
  'com.ng', 'org.ng', 'gov.ng', 'edu.ng',
  'co.ke', 'or.ke', 'go.ke', 'ac.ke',
  'com.eg', 'org.eg', 'gov.eg', 'edu.eg',
  'com.sa', 'org.sa', 'gov.sa', 'edu.sa',
  'com.ua', 'org.ua', 'gov.ua', 'edu.ua',
  'co.il', 'org.il', 'gov.il', 'ac.il',
  'com.co', 'org.co', 'gov.co', 'edu.co',
  'com.pe', 'org.pe', 'gob.pe', 'edu.pe',
  'com.pl', 'org.pl', 'net.pl', 'edu.pl', 'gov.pl',
  'com.ve', 'com.ec', 'com.uy', 'com.py', 'com.bo',
]);

/** Platforms where each customer gets a subdomain (free hosting / tunnels). */
export const PRIVATE_SUFFIXES = new Set([
  'github.io', 'gitlab.io', 'herokuapp.com', 'blogspot.com', 'blogspot.co.id', 'wordpress.com',
  'weebly.com', 'wixsite.com', '000webhostapp.com', 'netlify.app', 'vercel.app', 'pages.dev',
  'workers.dev', 'web.app', 'firebaseapp.com', 'appspot.com', 'azurewebsites.net', 'cloudfront.net',
  's3.amazonaws.com', 'r2.dev', 'onrender.com', 'glitch.me', 'repl.co', 'replit.app', 'ngrok.io',
  'ngrok-free.app', 'trycloudflare.com', 'duckdns.org', 'no-ip.org', 'ddns.net', 'hopto.org',
  'sytes.net', 'zapto.org', 'myshopify.com', 'notion.site', 'carrd.co', 'webflow.io',
  'framer.website', 'strikingly.com', 'mystrikingly.com', 'godaddysites.com', 'surge.sh',
  'fly.dev', 'railway.app', 'pythonanywhere.com', 'infinityfreeapp.com', 'epizy.com', 'rf.gd',
  'tiiny.site', 'azurestaticapps.net', 'dweb.link', 'blob.core.windows.net', 'web.core.windows.net',
]);

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

export function normalizeHost(host) {
  return String(host ?? '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
}

export function isIPv4(host) {
  return IPV4_RE.test(normalizeHost(host));
}

export function isIPv6(host) {
  const h = normalizeHost(host);
  return h.includes(':') && /^[0-9a-f:.]+$/.test(h);
}

export function isIPAddress(host) {
  return isIPv4(host) || isIPv6(host);
}

export function isPrivateIPv4(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return (
    p[0] === 10 ||
    p[0] === 127 ||
    p[0] === 0 ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
  );
}

export function getRegistrableDomain(hostInput) {
  const host = normalizeHost(hostInput);
  if (!host || isIPAddress(host)) return host;
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  for (let n = Math.min(4, labels.length - 1); n >= 2; n--) {
    const suffix = labels.slice(-n).join('.');
    if (PRIVATE_SUFFIXES.has(suffix) || MULTI_PART_SUFFIXES.has(suffix)) {
      return labels.slice(-(n + 1)).join('.');
    }
  }
  return labels.slice(-2).join('.');
}

/** "login.paypal.com" -> ["login"]; "a.b.example.co.uk" -> ["a","b"] */
export function getSubdomainLabels(hostInput) {
  const host = normalizeHost(hostInput);
  const reg = getRegistrableDomain(host);
  if (!host || host === reg || isIPAddress(host)) return [];
  return host.slice(0, host.length - reg.length - 1).split('.').filter(Boolean);
}

/** "paypal.com" -> "paypal"; "example.co.uk" -> "example" */
export function getBrandLabel(registrable) {
  return String(registrable).split('.')[0] || '';
}

/** Public-suffix part of a registrable domain ("co.uk", "com", "github.io"). */
export function getSuffix(registrable) {
  const parts = String(registrable).split('.');
  return parts.slice(1).join('.');
}

export function getTld(hostInput) {
  const labels = normalizeHost(hostInput).split('.');
  return labels[labels.length - 1] || '';
}

export function isSameOrSubdomain(host, domain) {
  const h = normalizeHost(host);
  const d = normalizeHost(domain);
  return h === d || h.endsWith('.' + d);
}

export function isPrivateSuffixHost(hostInput) {
  const host = normalizeHost(hostInput);
  const labels = host.split('.');
  for (let n = Math.min(4, labels.length - 1); n >= 2; n--) {
    if (PRIVATE_SUFFIXES.has(labels.slice(-n).join('.'))) return true;
  }
  return false;
}

/* ------------------------------------------------------------------ */
/* Confusable characters (homoglyphs) and typosquatting helpers        */
/* ------------------------------------------------------------------ */

const CONFUSABLES = {
  // Cyrillic
  'а': 'a', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
  'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i', 'ї': 'i', 'ј': 'j', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'һ': 'h',
  'ӏ': 'l', 'ѡ': 'w', 'ь': 'b', 'ғ': 'f', 'ԍ': 'g',
  // Greek
  'α': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'ι': 'i', 'κ': 'k', 'χ': 'x', 'ε': 'e',
  'η': 'n', 'ω': 'w', 'β': 'b', 'γ': 'y', 'μ': 'u',
  // Armenian
  'ց': 'g', 'ո': 'n', 'ս': 'u', 'օ': 'o', 'զ': 'q', 'ա': 'a', 'հ': 'h', 'ի': 'h', 'ց': 'g',
  // Latin look-alikes / IPA / small caps
  'ɑ': 'a', 'ɡ': 'g', 'ı': 'i', 'ɩ': 'i', 'ⅼ': 'l', 'ⅰ': 'i', 'ᴏ': 'o', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
  'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴘ': 'p', 'ʀ': 'r',
  'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z', 'ø': 'o', 'đ': 'd', 'ł': 'l',
  'ħ': 'h', 'ŧ': 't', 'ß': 'ss', 'æ': 'ae', 'œ': 'oe', 'ƒ': 'f', 'ʙ': 'b', 'ɦ': 'h', 'ɱ': 'm',
};

/**
 * Map visually confusable characters to their Latin look-alike.
 * Returns the "skeleton" of a string (lower-case, no diacritics).
 */
export function confusableSkeleton(input) {
  const nfkd = String(input ?? '').normalize('NFKD').toLowerCase().replace(/\p{M}+/gu, '');
  let out = '';
  for (const ch of nfkd) out += CONFUSABLES[ch] ?? ch;
  return out;
}

/** Character substitutions used in typosquatting: paypa1 -> paypal, micr0soft -> microsoft */
export function leetVariants(label) {
  let base = String(label)
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/\$/g, 's')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
  const variants = new Set();
  variants.add(base.replace(/1/g, 'l'));
  variants.add(base.replace(/1/g, 'i'));
  return [...variants];
}

/** Optimal-string-alignment (Damerau-Levenshtein) distance. */
export function damerauLevenshtein(a, b) {
  if (a === b) return 0;
  const la = a.length;
  const lb = b.length;
  if (!la) return lb;
  if (!lb) return la;
  const d = Array.from({ length: la + 1 }, () => new Array(lb + 1).fill(0));
  for (let i = 0; i <= la; i++) d[i][0] = i;
  for (let j = 0; j <= lb; j++) d[0][j] = j;
  for (let i = 1; i <= la; i++) {
    for (let j = 1; j <= lb; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[la][lb];
}

export function shannonEntropy(str) {
  const s = String(str);
  if (!s.length) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const c of freq.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Heuristic for algorithmically generated / random-looking labels. */
export function looksRandom(label) {
  const s = String(label).replace(/-/g, '');
  if (s.length < 10) return false;
  const letters = s.replace(/[^a-z]/g, '');
  const vowels = (letters.match(/[aeiou]/g) || []).length;
  const digits = (s.match(/\d/g) || []).length;
  const vowelRatio = letters.length ? vowels / letters.length : 0;
  const entropy = shannonEntropy(s);
  const longConsonantRun = /[^aeiou\d]{6,}/.test(s);
  return (entropy > 3.3 && (vowelRatio < 0.22 || longConsonantRun)) || digits / s.length > 0.4;
}

const SCRIPT_TESTS = [
  ['Latin', /\p{Script=Latin}/u],
  ['Cyrillic', /\p{Script=Cyrillic}/u],
  ['Greek', /\p{Script=Greek}/u],
  ['Armenian', /\p{Script=Armenian}/u],
  ['Hebrew', /\p{Script=Hebrew}/u],
  ['Arabic', /\p{Script=Arabic}/u],
  ['Han', /\p{Script=Han}/u],
  ['Hiragana', /\p{Script=Hiragana}/u],
  ['Katakana', /\p{Script=Katakana}/u],
  ['Hangul', /\p{Script=Hangul}/u],
  ['Thai', /\p{Script=Thai}/u],
  ['Devanagari', /\p{Script=Devanagari}/u],
];

export function scriptsOf(str) {
  const found = new Set();
  for (const [name, re] of SCRIPT_TESTS) if (re.test(str)) found.add(name);
  return found;
}

/** Unicode (display) form of a host, resolving punycode labels. */
export function toUnicodeHost(host) {
  return hostToUnicode(normalizeHost(host));
}

/**
 * Normalise a display name / brand alias for comparison:
 * lower-case, no diacritics, punctuation -> spaces ("J&T Express" -> "j t express").
 */
export function normalizeName(str) {
  return confusableSkeleton(str)
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

export function parseUrlSafe(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return null;
  try {
    return new URL(s);
  } catch {
    // fall through
  }
  if (/^(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(\/|$)/i.test(s)) {
    try {
      return new URL('http://' + s);
    } catch {
      return null;
    }
  }
  return null;
}

/* ------------------------------------------------------------------ */
/* Country-code suffix helper (used for brands that own ccTLD variants) */
/* ------------------------------------------------------------------ */

/** ccTLDs that are free / heavily abused: a brand label there is NOT assumed official. */
const ABUSED_CC_TLDS = new Set(['tk', 'ml', 'ga', 'cf', 'gq', 'cc', 'pw', 'ws', 'su', 'to', 'la', 'vu', 'cn', 'ru', 'ir', 'kp']);

/** "co.id", "com.au", "de", "fr" -> true ; "com", "net", "xyz", "tk" -> false */
export function isCountrySuffix(suffix) {
  const s = String(suffix ?? '').toLowerCase();
  if (!/^(?:(?:com?|org|net|gov|edu|ac|or|ne|go|gob|gv|mil|sch)\.)?[a-z]{2}$/.test(s)) return false;
  const cc = s.slice(-2);
  return !ABUSED_CC_TLDS.has(cc);
}
