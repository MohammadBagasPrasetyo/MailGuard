/**
 * Structural domain-pattern detection (no brand list needed).
 *
 * Complements lookalike.js (which compares against known brands) by flagging
 * how the host NAME is built, the way phishing domains are often assembled:
 *
 *   structure : many hyphens (secure-login-verify-account.example), several
 *               lure words, "com"/"co-id" written as words inside the label
 *               (bca-co-id.example), a real-looking domain inside the
 *               subdomain (bca.co.id.verify.example), very long or deeply
 *               nested hosts, doubled / leading / trailing hyphens
 *   chars     : characters that should not be in a host name or that imitate
 *               punctuation (dot and hyphen look-alikes, underscore, invisible
 *               characters), digits used as letters (acc0unt, l0gin), and
 *               whole-script confusables (a Cyrillic name that reads as Latin)
 *
 * Every result carries the exact evidence it was based on. Nothing here makes
 * a network request; official / trusted domains are exempted by the caller.
 */

import { DOMAIN_LURE_WORDS } from './data/lists.js';
import { confusableSkeleton, getBrandLabel, getSubdomainLabels, scriptsOf } from './domain-utils.js';

// Words with real meaning as a label token. Short generic ones are excluded so
// "my-web-id" style names do not count as stacked lures.
const LURE_TOKENS = new Set([...DOMAIN_LURE_WORDS].filter((w) => w.length >= 4 && !['online', 'mobile', 'center', 'team', 'care', 'safe', 'sign', 'help'].includes(w)));

const DOT_LOOKALIKES = /[\u2024\u2027\u00B7\u0701\u0702\uFE52\uFF0E\u3002\uFF61\u30FB]/;
const HYPHEN_LOOKALIKES = /[\u2010\u2011\u2012\u2013\u2014\u2015\u2212\uFE58\uFE63\uFF0D\u058A\u05BE]/;
const INVISIBLE = /[\u00AD\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/;
const DOMAIN_IN_SUBDOMAIN = /(?:^|\.)[a-z0-9-]{2,}\.(?:com|net|org|gov|edu|mil|info|biz|(?:co|go|or|ac|sch|web|com|net|org|gov|edu)\.[a-z]{2})(?:\.|$)/;
const TLD_WORDS = new Set(['com', 'net', 'org', 'gov', 'edu']);
const CC_PAIRS = new Set(['co', 'go', 'or', 'ac', 'sch', 'web']);

const shown = (s, n = 60) => String(s).slice(0, n);

/** Undo digit-for-letter substitutions; "1" can be i or l, so two readings. */
function deleet(token) {
  const base = token.replace(/0/g, 'o').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/\$/g, 's').replace(/@/g, 'a');
  return [base.replace(/1/g, 'l'), base.replace(/1/g, 'i')];
}

/**
 * @param {{host:string, reg:string, unicodeHost:string, rawHost:string, rawAuthority?:string}} p
 * @returns {{structure:{conf:number, details:string[]}|null, chars:{conf:number, details:string[]}|null, confusable:{conf:number, detail:string}|null}}
 */
export function detectDomainPatterns({ host, reg, unicodeHost, rawHost, rawAuthority = '' }) {
  const structure = { conf: 0, details: [] };
  const chars = { conf: 0, details: [] };
  const mark = (bucket, conf, detail) => { bucket.conf = Math.max(bucket.conf, conf); bucket.details.push(detail); };

  // judge the name as people read it: punycode labels (xn--) are decoded first
  const uni = unicodeHost || host;
  const ureg = uni.split('.').slice(-reg.split('.').length).join('.');
  const label = getBrandLabel(ureg);
  const subs = getSubdomainLabels(host);
  const labels = uni.split('.');
  const tokens = label.split('-').filter(Boolean);
  const hyphens = (label.match(/-/g) || []).length;

  /* ---------- structure ---------- */
  if (hyphens >= 3) mark(structure, Math.min(0.75, 0.5 + 0.1 * (hyphens - 3)), `${hyphens} tanda hubung di nama domain "${shown(label)}"`);

  const lure = [...new Set(tokens.filter((t) => LURE_TOKENS.has(t)))];
  if (hyphens >= 1 && lure.length >= 2) mark(structure, lure.length >= 3 ? 0.8 : 0.6, `nama menumpuk kata pancingan: ${lure.slice(0, 4).join(' + ')}`);

  const tldTokenAt = tokens.findIndex((t, i) => i > 0 && (TLD_WORDS.has(t) || (CC_PAIRS.has(t) && tokens[i + 1] && tokens[i + 1].length === 2)));
  if (tokens.length >= 2 && tldTokenAt > 0) mark(structure, 0.7, `"${tokens[tldTokenAt]}" ditulis sebagai kata di dalam nama ("${shown(label)}"), meniru akhiran domain`);
  if (tokens.includes('dot') && tokens.length >= 3) mark(structure, 0.8, `kata "dot" menggantikan "." pada "${shown(label)}"`);

  if (subs.length >= 2 && DOMAIN_IN_SUBDOMAIN.test(subs.join('.'))) {
    mark(structure, 0.75, `"${shown(subs.join('.'))}" tampak seperti domain lain yang diletakkan di depan domain sebenarnya ${reg}`);
  }
  if (labels.length >= 6) mark(structure, 0.5, `${labels.length} bagian yang dipisah titik pada nama host`);
  if (uni.length > 60) mark(structure, 0.4, `nama host sangat panjang (${uni.length} karakter)`);
  else if (label.length >= 28) mark(structure, 0.4, `nama domain sangat panjang (${label.length} karakter)`);

  const bad = labels.filter((l) => !l.startsWith('xn--') && (l.includes('--') || l.startsWith('-') || l.endsWith('-')));
  if (bad.length) mark(structure, 0.5, `penempatan tanda hubung tidak lazim pada "${shown(bad[0])}"`);

  /* ---------- chars ---------- */
  if (DOT_LOOKALIKES.test(rawHost) || DOT_LOOKALIKES.test(rawAuthority)) mark(chars, 0.95, 'karakter yang mirip titik (.) dipakai di dalam nama host');
  if (HYPHEN_LOOKALIKES.test(rawHost) || HYPHEN_LOOKALIKES.test(rawAuthority)) mark(chars, 0.9, 'karakter yang mirip tanda hubung (-) dipakai di dalam nama host');
  if (INVISIBLE.test(rawAuthority)) mark(chars, 0.9, 'karakter tak terlihat tersembunyi di dalam nama host');
  if (host.includes('_')) mark(chars, 0.6, 'garis bawah (_) di nama host (tidak lazim pada domain asli)');

  for (const t of tokens) {
    if (t.length < 4 || !/[a-z]/.test(t) || !/[0-9$@]/.test(t) || t.startsWith('xn--')) continue;
    for (const d of deleet(t)) {
      const hit = [...LURE_TOKENS].find((w) => w.length >= 5 && d.includes(w) && !t.includes(w));
      if (hit) { mark(chars, 0.75, `"${shown(t, 30)}" memakai angka/simbol sebagai huruf dan terbaca "${hit}"`); break; }
    }
  }

  /* ---------- whole-script confusable (no brand needed) ---------- */
  let confusable = null;
  if (/[^\x00-\x7F]/.test(unicodeHost)) {
    const letters = unicodeHost.split('.').slice(0, -1).join('.');
    const scripts = scriptsOf(letters.replace(/[\d.-]/g, ''));
    if (scripts.size === 1 && !scripts.has('Latin')) {
      const skel = confusableSkeleton(letters);
      if (/^[a-z0-9.-]+$/.test(skel) && skel !== letters) {
        confusable = { conf: 0.8, detail: `"${shown(unicodeHost, 80)}" ditulis dengan huruf ${[...scripts][0]} yang tampak seperti kata Latin "${shown(skel, 60)}"` };
      }
    }
  }

  return {
    structure: structure.details.length ? { conf: structure.conf, details: structure.details.slice(0, 4) } : null,
    chars: chars.details.length ? { conf: chars.conf, details: chars.details.slice(0, 4) } : null,
    confusable,
  };
}
