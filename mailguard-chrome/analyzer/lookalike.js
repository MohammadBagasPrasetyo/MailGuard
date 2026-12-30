/**
 * Brand impersonation / lookalike-domain detection.
 *
 * Techniques (each yields a confidence 0..1):
 *   homoglyph      - Unicode/punycode label whose skeleton equals the brand
 *   leet           - digit/letter substitutions (paypa1, micr0soft)
 *   typosquat      - omission, repetition, transposition, adjacent-key replacement
 *   hyphenation    - pay-pal
 *   brand-lure     - brand token combined with a lure word (paypal-secure, login-paypal)
 *   brand-subdomain- brand domain/name placed in the subdomain of someone else's domain
 *   tld-swap       - same label, different (non-official) suffix
 *
 * Official domains (incl. ccTLD variants and ".go.id"-style suffixes) are never flagged.
 */

import { BRANDS } from './data/brands.js';
import { DOMAIN_LURE_WORDS } from './data/lists.js';
import {
  normalizeHost, getRegistrableDomain, getBrandLabel, getSuffix, getSubdomainLabels,
  isCountrySuffix, isIPAddress, confusableSkeleton, leetVariants, damerauLevenshtein,
  toUnicodeHost, scriptsOf, normalizeName,
} from './domain-utils.js';
import { hasPunycodeLabel } from './punycode.js';
import { SUSPICIOUS_TLDS } from './data/lists.js';

/* ------------------------------ keyboard adjacency ------------------------------ */
const ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
const KEY_POS = new Map();
ROWS.forEach((row, r) => [...row].forEach((ch, c) => KEY_POS.set(ch, { x: c + r * 0.5, y: r })));

function adjacentKeys(a, b) {
  const p = KEY_POS.get(a);
  const q = KEY_POS.get(b);
  if (!p || !q || a === b) return false;
  return Math.abs(p.y - q.y) <= 1 && Math.abs(p.x - q.x) <= 1.01;
}

/** Classify a distance-1 edit from brand token `b` to candidate label `a`. */
export function typoKind(a, b) {
  if (a === b) return null;
  if (a.length === b.length) {
    const diffs = [];
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) diffs.push(i);
    if (diffs.length === 1) return adjacentKeys(a[diffs[0]], b[diffs[0]]) ? 'adjacent-key' : 'replacement';
    if (diffs.length === 2 && diffs[1] === diffs[0] + 1 && a[diffs[0]] === b[diffs[1]] && a[diffs[1]] === b[diffs[0]]) return 'transposition';
    return null;
  }
  if (a.length === b.length - 1) {
    for (let i = 0; i < b.length; i++) if (b.slice(0, i) + b.slice(i + 1) === a) return 'omission';
    return null;
  }
  if (a.length === b.length + 1) {
    for (let i = 0; i < a.length; i++) {
      if (a.slice(0, i) + a.slice(i + 1) === b) return (a[i] === a[i - 1] || a[i] === a[i + 1]) ? 'repetition' : 'insertion';
    }
  }
  return null;
}

/* ------------------------------ official-domain check ------------------------------ */

function brandLabels(brand) {
  if (!brand._labels) brand._labels = new Set(brand.domains.map((d) => getBrandLabel(d)));
  return brand._labels;
}

export function isOfficialDomain(brand, hostInput) {
  const host = normalizeHost(hostInput);
  if (!host) return false;
  const reg = getRegistrableDomain(host);
  if (brand.domains.includes(reg)) return true;
  if (brand.domainSuffixes?.some((s) => host.endsWith(s))) return true;
  if (brand.ccTld && brandLabels(brand).has(getBrandLabel(reg)) && isCountrySuffix(getSuffix(reg))) return true;
  return false;
}

/** The brand that officially owns this host, or null. */
export function findOwnerBrand(hostInput, brands = BRANDS) {
  for (const brand of brands) if (isOfficialDomain(brand, hostInput)) return brand;
  return null;
}

/** Build a brand-like record from a user-protected domain ("mycompany.com"). */
export function brandFromDomain(domain) {
  const reg = getRegistrableDomain(String(domain).toLowerCase().trim());
  const label = getBrandLabel(reg);
  return {
    id: `user:${reg}`, name: reg, aliases: [], weakAliases: [], tokens: label.length >= 3 ? [label] : [],
    domains: [reg], domainSuffixes: [], ccTld: false, user: true,
  };
}

/* ------------------------------ lookalike detection ------------------------------ */

const STRONG_TYPOS = new Set(['omission', 'repetition', 'transposition', 'adjacent-key']);

function hasLureWord(str) {
  const parts = String(str).split(/[^a-z0-9]+/).filter(Boolean);
  if (parts.some((p) => DOMAIN_LURE_WORDS.has(p))) return true;
  for (const w of DOMAIN_LURE_WORDS) if (w.length >= 5 && str.includes(w)) return true;
  return false;
}

function stripLure(str) {
  let s = str;
  for (const w of [...DOMAIN_LURE_WORDS].sort((a, b) => b.length - a.length)) {
    if (w.length >= 3) s = s.split(w).join('');
  }
  return s.replace(/[^a-z0-9]/g, '');
}

/**
 * Check one host against one brand. Returns best match or null.
 * @returns {{brand, technique, confidence, detail}|null}
 */
export function matchBrand(hostInput, brand) {
  const host = normalizeHost(hostInput);
  if (!host || isIPAddress(host)) return null;
  if (isOfficialDomain(brand, host)) return null;

  const reg = getRegistrableDomain(host);
  const asciiLabel = getBrandLabel(reg);
  const unicodeHost = toUnicodeHost(host);
  const unicodeReg = getRegistrableDomain(unicodeHost);
  const uniLabel = getBrandLabel(unicodeReg);
  const matches = [];
  const add = (technique, confidence, detail) => matches.push({ brand, technique, confidence, detail });

  const tokens = (brand.tokens || []).filter((t) => t.length >= 3);
  const skeletonLabel = confusableSkeleton(uniLabel).replace(/[^a-z0-9-]/g, '');
  const skeletonHyphenless = skeletonLabel.replace(/-/g, '');

  for (const t of tokens) {
    /* 1. homoglyph */
    if ((uniLabel !== asciiLabel || /[^\x00-\x7F]/.test(uniLabel)) && (skeletonLabel === t || skeletonHyphenless === t)) {
      add('homoglyph', 0.97, `"${uniLabel}" tampak seperti "${t}" karena memakai huruf yang mirip`);
      continue;
    }
    /* 2. leet */
    if (asciiLabel !== t && /[0-9@$]|rn|vv/.test(asciiLabel)) {
      const variants = leetVariants(asciiLabel);
      if (variants.some((v) => v === t || v.replace(/-/g, '') === t)) {
        add('leet', 0.9, `"${asciiLabel}" mengganti karakter agar mirip "${t}"`);
        continue;
      }
    }
    /* 3. TLD swap (same label, other suffix) */
    if (asciiLabel === t) {
      const suspicious = SUSPICIOUS_TLDS.has(getSuffix(reg).split('.').pop());
      add('tld-swap', suspicious ? 0.8 : 0.6, `"${reg}" memakai nama "${t}" tetapi bukan domain ${brand.name}`);
      continue;
    }
    /* 4. hyphenation: pay-pal */
    if (t.length >= 5 && asciiLabel.includes('-') && asciiLabel.replace(/-/g, '') === t) {
      add('hyphenation', 0.75, `"${asciiLabel}" adalah "${t}" yang dipisah tanda hubung`);
      continue;
    }
    /* 5. typosquat (len >= 5) */
    if (t.length >= 5 && Math.abs(asciiLabel.length - t.length) <= 1 && damerauLevenshtein(asciiLabel, t) === 1) {
      const kind = typoKind(asciiLabel, t);
      if (kind && STRONG_TYPOS.has(kind)) {
        add('typosquat', 0.8, `"${asciiLabel}" adalah salah ketik (${kind}) dari "${t}"`);
        continue;
      }
      if (kind && t.length >= 7) {
        add('typosquat', 0.5, `"${asciiLabel}" hanya berbeda satu karakter dari "${t}"`);
        continue;
      }
    }
    /* 6. brand + lure inside the registrable label */
    // also try the leet-normalised label so "paypa1-secure" is read as "paypal-secure"
    const variants = [{ v: asciiLabel, leet: false }];
    if (/[0-9@$]|rn|vv/.test(asciiLabel)) for (const lv of leetVariants(asciiLabel)) if (lv !== asciiLabel) variants.push({ v: lv, leet: true });
    let lureDone = false;
    for (const { v, leet } of variants) {
      const parts = v.split('-');
      if (parts.includes(t) && parts.length > 1) {
        const base = hasLureWord(v.replace(t, '')) ? 0.88 : 0.7;
        add(leet ? 'leet' : 'brand-lure', leet ? Math.max(base, 0.9) : base, `"${asciiLabel}" menggabungkan "${t}" dengan kata tambahan${leet ? ' dan karakter yang ditukar' : ''}`);
        lureDone = true;
        break;
      }
      if (t.length >= 4 && v !== t && (v.startsWith(t) || v.endsWith(t))) {
        const rest = v.startsWith(t) ? v.slice(t.length) : v.slice(0, -t.length);
        if (hasLureWord(rest) && stripLure(rest) === '') {
          add(leet ? 'leet' : 'brand-lure', leet ? 0.9 : 0.85, `"${asciiLabel}" adalah "${t}" ditambah kata pancingan${leet ? ' dengan karakter yang ditukar' : ''}`);
          lureDone = true;
          break;
        }
        if (!leet && t.length >= 7 && /^[0-9]{1,4}$/.test(rest.replace(/-/g, ''))) { add('brand-lure', 0.5, `"${asciiLabel}" adalah "${t}" dengan angka di belakangnya`); lureDone = true; break; }
      }
    }
    if (lureDone) continue;
  }

  /* 7. brand placed in subdomain labels of a foreign registrable domain */
  const subLabels = getSubdomainLabels(host);
  if (subLabels.length) {
    const subStr = subLabels.join('.');
    const hostNoReg = host.slice(0, host.length - reg.length);
    for (const d of brand.domains) {
      if (hostNoReg.includes(d + '.') || hostNoReg.includes(d.replace(/\./g, '-') + '.')) {
        add('brand-subdomain', 0.95, `"${d}" muncul sebelum domain sebenarnya "${reg}"`);
      }
    }
    for (const t of tokens) {
      if (subLabels.includes(t)) add('brand-subdomain', t.length >= 5 ? 0.8 : 0.6, `"${t}" adalah subdomain dari domain yang tidak terkait "${reg}"`);
      else if (t.length >= 5 && subStr.includes(t)) add('brand-subdomain', 0.65, `"${t}" muncul di dalam subdomain "${reg}"`);
    }
  }

  if (!matches.length) return null;
  matches.sort((a, b) => b.confidence - a.confidence);
  return matches[0];
}

/**
 * Find the best lookalike match across brands. Skips trusted domains.
 * @param {string} hostInput
 * @param {{brands?:Array, protectedDomains?:string[], trustedDomains?:string[]}} opts
 */
export function detectLookalike(hostInput, opts = {}) {
  const host = normalizeHost(hostInput);
  const trusted = (opts.trustedDomains || []).map((d) => getRegistrableDomain(d));
  if (trusted.includes(getRegistrableDomain(host))) return null;
  const brands = [...(opts.brands || BRANDS), ...(opts.protectedDomains || []).map(brandFromDomain)];
  let best = null;
  for (const brand of brands) {
    const m = matchBrand(host, brand);
    if (m && (!best || m.confidence > best.confidence)) best = m;
  }
  return best;
}

/* ------------------------------ display-name helpers ------------------------------ */

const ROLE_CONTEXT = /\b(support|security|service|services|team|care|help|helpdesk|billing|account|accounts|admin|official|notification|notifications|alert|alerts|verification|noreply|no reply|customer|payments?|refund|resolution|center|centre|id|login|sign ?in)\b/;

/**
 * Brands referenced by a display name. A strong alias matches alone; a weak
 * alias only counts together with an organisational word.
 */
export function brandsInName(displayName, brands = BRANDS) {
  const name = normalizeName(displayName);
  if (!name) return [];
  const padded = ` ${name} `;
  const hasRole = ROLE_CONTEXT.test(name);
  const hits = [];
  for (const brand of brands) {
    let matched = null;
    for (const alias of brand.aliases || []) {
      const a = normalizeName(alias);
      if (a && padded.includes(` ${a} `)) { matched = alias; break; }
    }
    if (!matched && hasRole) {
      for (const alias of brand.weakAliases || []) {
        const a = normalizeName(alias);
        if (a && padded.includes(` ${a} `)) { matched = alias; break; }
      }
    }
    // compact form "paypalsupport" / "paypal-support" inside a single word
    if (!matched) {
      for (const t of brand.tokens || []) {
        if (t.length >= 6 && name.replace(/ /g, '').includes(t) && !(brand.weakAliases || []).includes(t)) { matched = t; break; }
      }
    }
    if (matched) hits.push({ brand, alias: matched });
  }
  return hits;
}

export function mixedScriptTokens(text, max = 8) {
  const out = [];
  for (const token of String(text).split(/[\s,.;:!?()[\]{}"'<>/\\|]+/)) {
    if (token.length < 3 || /^[\x00-\x7F]+$/.test(token)) continue;
    const s = scriptsOf(token);
    if (s.has('Latin') && (s.has('Cyrillic') || s.has('Greek') || s.has('Armenian'))) {
      out.push(token);
      if (out.length >= max) break;
    }
  }
  return out;
}

export { hasPunycodeLabel };
