/**
 * URL analysis. MailGuard never visits, fetches or expands links: every
 * decision is made from the URL string, anchor text and sender context.
 */

import { unwrapRedirects } from './redirect-unwrap.js';
import {
  URL_SHORTENERS, SUSPICIOUS_TLDS, ESP_DOMAINS, REDIRECT_PARAMS, DOMAIN_LURE_WORDS,
} from './data/lists.js';
import { EXECUTABLE_EXT, MACRO_EXT, ARCHIVE_EXT, CONTAINER_EXT, HTML_EXT } from './data/file-types.js';
import {
  normalizeHost, getRegistrableDomain, getSubdomainLabels, getTld, getBrandLabel, isIPAddress,
  isPrivateIPv4, isIPv4, isPrivateSuffixHost, looksRandom, toUnicodeHost, scriptsOf, parseUrlSafe,
  isSameOrSubdomain,
} from './domain-utils.js';
import { hasPunycodeLabel } from './punycode.js';
import { detectDomainPatterns } from './domain-patterns.js';
import { detectLookalike, findOwnerBrand, isOfficialDomain, brandsInName } from './lookalike.js';
import { defangUrl, safeText, stripInvisible } from './sanitize.js';

const TEXT_URL_RE = /\b(?:https?:\/\/|www\.)[^\s<>"'`\])}]+/gi;
const BARE_DOMAIN_RE = /\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|biz|io|co|id|xyz|top|click|link|online|site|shop|me|ai|app|live|support|work|ly|gl|to|cc|tk|ml|ga|cf|gq|ru|cn|us|uk|de|icu|vip|club|buzz|store|cloud|page|dev)(?![a-z0-9-])(?:\/[^\s<>"'`\])}]*)?/gi;
const SHOWN_DOMAIN_RE = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+(?:com|net|org|info|biz|io|co|id|xyz|top|click|link|online|site|shop|me|ai|app|live|support|work|ly|gl|to|cc|tk|ml|ga|cf|gq|ru|cn|us|uk|de|icu|vip|club|buzz|store|cloud|page|dev|gov|edu|au|ca|fr|jp|sg|my|in))(?![a-z0-9-])(?::\d+)?(?:[/?#]\S*)?/i;
const CRED_PATH_RE = /(?:^|[/_.=-])(?:log-?in|sign-?in|signin|logon|verify|verification|account|secure|update|password|passwd|auth|webscr|billing|wallet|recover(?:y)?|unlock|validate|confirm|banking)(?:[/_.=?&-]|$)/i;
const LURE_SUBDOMAIN = new Set(['login', 'signin', 'secure', 'verify', 'account', 'accounts', 'auth', 'update', 'billing', 'support', 'webmail', 'portal', 'wallet', 'security', 'recovery', 'online']);

const FLAG_TO_ID = {
  shortener: 'url.shortener', ip: 'url.ip-address', idn: 'url.punycode-idn', homograph: 'url.homograph',
  lookalike: 'url.lookalike-brand', subdomain: 'url.suspicious-subdomain', obfuscation: 'url.obfuscation',
  http: 'url.insecure-http', redirect: 'url.redirect-param', mismatch: 'url.link-text-mismatch',
  tld: 'url.suspicious-tld', hosting: 'url.free-hosting', credpath: 'url.credential-path',
  random: 'url.random-domain', download: 'url.dangerous-download', scheme: 'url.dangerous-scheme',
  blocklisted: 'url.user-blocklisted', iocListed: 'url.ioc-match',
  structure: 'url.domain-structure', chars: 'url.unusual-chars',
};

function trimUrl(s) {
  return s.replace(/[.,;:!?'"]+$/, '').replace(/\)$/, (m, off, str) => ((str.match(/\(/g) || []).length < (str.match(/\)/g) || []).length ? '' : m));
}

/** URLs / domains written as plain text in the message body. */
export function extractTextUrls(text, limit = 60) {
  const out = [];
  const seen = new Set();
  const push = (u) => {
    const k = u.toLowerCase();
    if (!seen.has(k) && out.length < limit) { seen.add(k); out.push(u); }
  };
  const t = String(text || '').slice(0, 100000);
  let m;
  TEXT_URL_RE.lastIndex = 0;
  while ((m = TEXT_URL_RE.exec(t))) push(trimUrl(m[0]));
  BARE_DOMAIN_RE.lastIndex = 0;
  while ((m = BARE_DOMAIN_RE.exec(t))) {
    const before = t[m.index - 1];
    if (before === '@' || before === '.' || /[a-z0-9]/i.test(before || '')) continue;
    const u = trimUrl(m[0]);
    if (!/^(?:https?:\/\/|www\.)/i.test(u)) push(u);
  }
  return out;
}

function rawHostOf(raw) {
  const m = String(raw).match(/^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#\\]*@)?(\[[^\]]+\]|[^/?#:\\]+)/i);
  return m ? m[1] : '';
}

function tryDecode(v) {
  try { return decodeURIComponent(v); } catch { return v; }
}

function pathExt(pathname) {
  const m = pathname.toLowerCase().match(/\.([a-z0-9]{1,12})(?:$|[?#;])/);
  return m ? m[1] : '';
}

/**
 * Analyse one URL. Returns a record with flags [{flag, conf, detail}].
 */
function analyzeOne(entry, ctx, depth = 0) {
  const raw = stripInvisible(entry.href).trim();
  const rec = { raw, href: raw, host: '', reg: '', kinds: [entry.kind || 'link'], text: entry.text || '', flags: [], embedded: [] };
  const add = (flag, conf, detail) => rec.flags.push({ flag, conf, detail });

  if (/^(?:mailto|tel|sms|cid):/i.test(raw)) return null;
  if (/^(?:javascript|vbscript|data):/i.test(raw)) {
    add('scheme', /^data:image\//i.test(raw) ? 0.3 : 0.95, `URL berawalan ${raw.slice(0, raw.indexOf(':') + 1)}`);
    rec.href = raw.slice(0, 40);
    return rec;
  }

  const u = parseUrlSafe(raw);
  if (!u || !u.hostname) return null;
  const host = normalizeHost(u.hostname);
  const reg = getRegistrableDomain(host);
  rec.host = host;
  rec.reg = reg;
  rec.href = u.href;
  rec.scheme = u.protocol.replace(':', '');
  if (!/^https?:$/.test(u.protocol)) return null;
  // bare "example.com/x" in text has no scheme: parseUrlSafe assumed http://, which must not count as insecure
  const schemeAssumed = !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw);

  const trusted = ctx.trusted.includes(reg);
  const owner = findOwnerBrand(host);
  const senderReg = ctx.senderReg;
  const sameAsSender = !!senderReg && (reg === senderReg || isSameOrSubdomain(host, senderReg));
  rec.owner = owner?.id || null;

  /* ---- user blocklist wins over everything ---- */
  if (ctx.blocklist.some((b) => (b.includes('/') ? u.href.toLowerCase().startsWith(b) : getRegistrableDomain(b) === reg))) {
    add('blocklisted', 1, `${reg} ada di daftar blokir Anda`);
  }
  /* ---- imported threat lists: exact URL, listed domain or listed IP (a domain you trust is exempt) ---- */
  if (ctx.ioc && !trusted) {
    const hit = ctx.ioc.matchUrl(u.href) || ctx.ioc.matchDomain(host) || (isIPv4(host) ? ctx.ioc.matchIp(host) : null);
    if (hit) add('iocListed', 1, `${hit.type} "${safeText(hit.entry, 80)}" tercantum di daftar ancaman "${safeText(hit.list, 60)}"`);
  }
  if (trusted && !rec.flags.length) return rec;

  /* ---- shortener ---- */
  if (URL_SHORTENERS.has(host) || URL_SHORTENERS.has(reg)) {
    const ownShortener = owner && (owner.id === ctx.senderOwnerId);
    if (!ownShortener && !sameAsSender) add('shortener', u.pathname.length > 1 ? 0.9 : 0.5, `${host} menyembunyikan tujuan sebenarnya`);
  }

  /* ---- IP-based ---- */
  if (isIPAddress(host)) {
    const priv = isIPv4(host) && isPrivateIPv4(host);
    add('ip', priv ? 0.7 : 0.95, `tautan menuju alamat IP ${priv ? 'privat ' : ''}${host}`);
  }

  /* ---- obfuscation ---- */
  const obf = [];
  const rawHost = rawHostOf(raw);
  let obfConf = 0;
  if (u.username || u.password) {
    const looksLikeHost = /[.]/.test(tryDecode(u.username || ''));
    obf.push(`info pengguna "${safeText(u.username, 40)}@" mendahului host sebenarnya ${host}`);
    obfConf = Math.max(obfConf, looksLikeHost ? 0.95 : 0.7);
  }
  if (rawHost && !/^\[/.test(rawHost) && (/^(?:0x[0-9a-f]+|\d{6,})$/i.test(rawHost) || (/^[0-9a-fx.]+$/i.test(rawHost) && /(?:^|\.)(?:0x[0-9a-f]+|0\d+)(?:\.|$)/i.test(rawHost)))) {
    obf.push(`host numerik "${safeText(rawHost, 40)}" adalah alamat IP yang disandikan (${host})`);
    obfConf = Math.max(obfConf, 0.95);
  }
  if (rawHost && /%[0-9a-f]{2}/i.test(rawHost)) { obf.push('sandi persen (%) di dalam nama host'); obfConf = Math.max(obfConf, 0.8); }
  const pctCount = (u.pathname + u.search).match(/%[0-9a-f]{2}/gi)?.length || 0;
  const pq = (u.pathname + u.search).length;
  if (pq > 30 && (pctCount * 3) / pq > 0.3) { obf.push(`${pctCount} karakter bersandi persen (%) di dalam path`); obfConf = Math.max(obfConf, 0.5); }
  if (u.port && !['80', '443'].includes(u.port)) { obf.push(`port tidak lazim :${u.port}`); obfConf = Math.max(obfConf, 0.5); }
  if (/[\\\s]/.test(raw.replace(/^\s+|\s+$/g, '')) || /https?:\/\/[^/]*\\/.test(raw)) { obf.push('garis miring terbalik (\\) atau spasi di dalam URL'); obfConf = Math.max(obfConf, 0.5); }
  if (obf.length) add('obfuscation', obfConf, obf.join('; '));

  const isOfficialOrOwn = !!owner || sameAsSender || trusted;

  /* ---- IDN / homograph / lookalike ---- */
  const unicodeHost = toUnicodeHost(host);
  // non-ASCII that the URL parser already folded to plain ASCII (e.g. a full-width dot) is not an IDN; the unusual-chars check reports it
  const idn = hasPunycodeLabel(host) || (/[^\x00-\x7F]/.test(rawHost) && unicodeHost !== host);
  // A link on the sender's own domain is NOT exempt here: if the sender domain is itself a lookalike,
  // links to it are independent evidence. Only genuine brand owners and trusted domains are exempt.
  const look = (owner || trusted) ? null : detectLookalike(host, { protectedDomains: ctx.protectedDomains, trustedDomains: ctx.trusted });
  if (idn) {
    // scripts are judged per label (the TLD is not part of the name: "яндекс.com" is not mixed-script)
    const labelScripts = unicodeHost.split('.').slice(0, -1).map((l) => scriptsOf(l.replace(/[\d-]/g, '')));
    const scripts = new Set(labelScripts.flatMap((x) => [...x]));
    const mixed = labelScripts.some((x) => x.size > 1);
    if (mixed || look?.technique === 'homoglyph') {
      add('homograph', mixed ? 0.95 : 0.97, `"${safeText(unicodeHost, 80)}" ${mixed ? `mencampur aksara (${[...scripts].join(' + ')})` : `menyamar sebagai ${look.brand.name}`}`);
    } else {
      add('idn', scripts.size === 1 && !scripts.has('Latin') ? 0.4 : 0.6, `${host} adalah punycode untuk "${safeText(unicodeHost, 80)}"`);
    }
  }
  /* ---- structural patterns: hyphens, dots, odd characters, whole-script confusables ---- */
  if (!isOfficialOrOwn && !ESP_DOMAINS.has(reg) && !isIPAddress(host)) {
    const origAuthority = String(entry.href || '').replace(/^\s*[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#\\]/)[0];
    const dp = detectDomainPatterns({ host, reg, unicodeHost, rawHost, rawAuthority: origAuthority });
    if (dp.confusable && !rec.flags.some((f) => f.flag === 'homograph')) add('homograph', dp.confusable.conf, dp.confusable.detail);
    if (dp.structure) add('structure', dp.structure.conf, safeText(dp.structure.details.join('; '), 220));
    if (dp.chars) add('chars', dp.chars.conf, safeText(dp.chars.details.join('; '), 220));
  }
  if (look) {
    if (look.technique === 'brand-subdomain') add('subdomain', look.confidence, look.detail);
    else if (look.technique !== 'homoglyph') add('lookalike', look.confidence, `${look.brand.name}: ${look.detail}`);
    else if (!rec.flags.some((f) => f.flag === 'homograph')) add('lookalike', look.confidence, `${look.brand.name}: ${look.detail}`);
  }

  /* ---- subdomain structure ---- */
  const subs = getSubdomainLabels(host);
  if (!isOfficialOrOwn && !isIPAddress(host)) {
    const lureSub = subs.filter((s) => LURE_SUBDOMAIN.has(s));
    if (lureSub.length && !rec.flags.some((f) => f.flag === 'subdomain')) add('subdomain', 0.4, `"${lureSub[0]}" ada di subdomain milik domain yang tidak terkait, ${reg}`);
    if (subs.length >= 4) add('subdomain', 0.35, `${subs.length} subdomain bertingkat di ${host}`);
  }

  /* ---- TLD / hosting / random ---- */
  if (!isOfficialOrOwn) {
    const tld = getTld(host);
    if (SUSPICIOUS_TLDS.has(tld)) add('tld', 0.6, `.${tld} adalah domain tingkat atas yang sering disalahgunakan`);
    if (isPrivateSuffixHost(host)) add('hosting', 0.5, `${reg} adalah platform hosting gratis / tunneling`);
    const label = getBrandLabel(reg);
    if (!idn && looksRandom(label)) add('random', 0.6, `"${label}" tampak dibuat acak`);
  }

  /* ---- HTTP vs HTTPS ---- */
  if (u.protocol === 'http:' && !schemeAssumed && !/^(?:localhost|127\.|0\.0\.0\.0)/.test(host)) {
    add('http', CRED_PATH_RE.test(u.pathname) || entry.kind === 'form' ? 0.9 : 0.6, 'tautan tidak terenkripsi (http://)');
  }

  /* ---- credential-looking path on an unrelated domain ---- */
  if (!isOfficialOrOwn && !ESP_DOMAINS.has(reg) && CRED_PATH_RE.test(u.pathname + u.search)) {
    const risky = rec.flags.some((f) => ['tld', 'hosting', 'random', 'ip', 'lookalike', 'subdomain'].includes(f.flag));
    add('credpath', risky ? 0.8 : 0.45, `kata kunci login/verifikasi di path URL pada ${reg}`);
  }

  /* ---- download of risky file types ---- */
  const ext = pathExt(u.pathname);
  if (ext) {
    const ec = EXECUTABLE_EXT.get(ext);
    if (ec) add('download', ec, `tautan mengunduh file ".${ext}"`);
    else if (MACRO_EXT.has(ext) || CONTAINER_EXT.has(ext)) add('download', 0.8, `tautan mengunduh file ".${ext}"`);
    else if (ARCHIVE_EXT.has(ext) && !isOfficialOrOwn) add('download', 0.5, `tautan mengunduh arsip ".${ext}"`);
    else if (HTML_EXT.has(ext) && !isOfficialOrOwn && ext !== 'html' && ext !== 'htm') add('download', 0.5, `tautan menuju file ".${ext}"`);
  }

  /* ---- embedded redirects (open redirect / chained / encoded), unwrapped offline ---- */
  if (depth === 0) {
    const hops = unwrapRedirects(u.href);
    if (hops.length) {
      const first = parseUrlSafe(hops[0].href);
      const treg = first?.hostname ? getRegistrableDomain(normalizeHost(first.hostname)) : '';
      const finalU = parseUrlSafe(hops[hops.length - 1].href);
      const freg = finalU?.hostname ? getRegistrableDomain(normalizeHost(finalU.hostname)) : treg;
      if (treg && (treg !== reg || freg !== reg)) {
        let conf = 0.75;
        if (ESP_DOMAINS.has(reg)) conf = 0.35;
        else if (sameAsSender || owner) conf = 0.3;
        if (hops.length > 1) conf = Math.min(1, conf + 0.25);
        if (hops.some((h) => h.via.startsWith('base64'))) conf = Math.min(1, conf + 0.1);
        const encoded = hops.some((h) => h.via.startsWith('base64')) ? ', disandikan' : '';
        add('redirect', conf, `${reg} meneruskan ke ${safeText(freg || treg, 60)}${hops.length > 1 ? ` (${hops.length} pengalihan berantai${encoded})` : encoded ? ' (disandikan)' : ''}`);
      }
      rec.chain = [{ href: u.href, via: 'link' }, ...hops].map((h) => ({ href: defangUrl(h.href, 120), via: h.via }));
      for (const h of hops) rec.embedded.push({ href: h.href, kind: 'embedded' });
    }
  }

  /* ---- link text vs destination ---- */
  const text = String(entry.text || '').trim();
  if (text && text.length <= 300 && entry.kind !== 'text') {
    const m = text.match(SHOWN_DOMAIN_RE);
    if (m) {
      const shownHost = normalizeHost(m[1]);
      const shownReg = getRegistrableDomain(shownHost);
      if (shownReg !== reg && !isSameOrSubdomain(host, shownReg) && !isSameOrSubdomain(shownHost, reg)) {
        let conf = 0.92;
        let note = '';
        if (ESP_DOMAINS.has(reg)) { conf = 0.35; note = ' (lewat layanan pengiriman/pelacakan email)'; }
        else if (sameAsSender && ctx.senderReg === shownReg) conf = 0.3;
        add('mismatch', conf, `teks tertulis "${safeText(shownHost, 60)}" tetapi tautan menuju "${safeText(host, 60)}"${note}`);
      }
    } else if (text.length <= 70) {
      for (const { brand, alias } of brandsInName(text)) {
        if (isOfficialDomain(brand, host) || trusted) continue;
        const conf = ESP_DOMAINS.has(reg) ? 0.25 : 0.55;
        add('mismatch', conf, `teks menyebut ${brand.name} ("${safeText(text, 50)}") tetapi tautan menuju "${safeText(host, 60)}"`);
        break;
      }
    }
  }

  return rec;
}

/**
 * @param {object} email normalised payload
 * @param {{trustedDomains?:string[], protectedDomains?:string[], blocklist?:string[], senderHost?:string, senderOwnerId?:string|null}} ctx
 */
export function analyzeUrls(email, ctx = {}) {
  const trusted = (ctx.trustedDomains || []).map((d) => getRegistrableDomain(String(d).toLowerCase()));
  const blocklist = (ctx.blocklist || []).map((d) => String(d).toLowerCase());
  const senderReg = ctx.senderHost ? getRegistrableDomain(ctx.senderHost) : '';
  const c = { trusted, blocklist, protectedDomains: ctx.protectedDomains || [], senderReg, senderOwnerId: ctx.senderOwnerId || null, ioc: ctx.ioc || null };

  /* ---- collect candidates ---- */
  const entries = [];
  const seen = new Set();
  const addEntry = (e) => {
    const key = `${(e.href || '').toLowerCase()}|${(e.text || '').slice(0, 40).toLowerCase()}`;
    if (!e.href || seen.has(key) || entries.length >= 150) return;
    seen.add(key);
    entries.push(e);
  };
  for (const l of email.links || []) addEntry({ href: l.href, text: l.text, kind: 'link', hidden: l.hidden, wrapped: l.wrapped });
  for (const f of email.htmlFlags?.forms || []) if (f.action) addEntry({ href: f.action, text: '', kind: 'form' });
  if (email.htmlFlags?.metaRefresh) addEntry({ href: email.htmlFlags.metaRefresh, text: '', kind: 'meta' });
  const anchorHrefs = new Set((email.links || []).map((l) => (l.href || '').toLowerCase()));
  for (const t of extractTextUrls(email.text)) if (!anchorHrefs.has(t.toLowerCase())) addEntry({ href: t, text: '', kind: 'text' });

  /* ---- analyse (+ one level of embedded redirect targets) ---- */
  const records = [];
  const byHref = new Map();
  for (const e of entries) {
    const rec = analyzeOne(e, c);
    if (!rec) continue;
    const key = rec.href.toLowerCase();
    if (byHref.has(key)) {
      const prev = byHref.get(key);
      if (!prev.kinds.includes(rec.kinds[0])) prev.kinds.push(rec.kinds[0]);
      for (const f of rec.flags) if (!prev.flags.some((x) => x.flag === f.flag && x.detail === f.detail)) prev.flags.push(f);
      continue;
    }
    byHref.set(key, rec);
    records.push(rec);
    for (const emb of rec.embedded) {
      const er = analyzeOne(emb, c, 1);
      if (er && !byHref.has(er.href.toLowerCase())) { byHref.set(er.href.toLowerCase(), er); records.push(er); }
    }
  }

  /* ---- aggregate to indicators ---- */
  const agg = new Map();
  for (const rec of records) {
    for (const f of rec.flags) {
      const id = FLAG_TO_ID[f.flag];
      if (!id) continue;
      if (!agg.has(id)) agg.set(id, { max: 0, regs: new Set(), evidence: [] });
      const a = agg.get(id);
      a.max = Math.max(a.max, f.conf);
      a.regs.add(rec.reg || rec.raw);
      if (a.evidence.length < 5) a.evidence.push(`${defangUrl(rec.href, 100)} — ${f.detail}`);
    }
  }
  const indicators = [];
  for (const [id, a] of agg) {
    indicators.push({ id, confidence: Math.min(1, a.max + 0.05 * Math.min(3, a.regs.size - 1)), evidence: a.evidence });
  }

  /* ---- links unrelated to sender (weak) ---- */
  const linkRecs = records.filter((r) => r.kinds.includes('link') && r.reg);
  const considered = linkRecs.filter((r) => !ESP_DOMAINS.has(r.reg) && !c.trusted.includes(r.reg));
  if (senderReg && considered.length && !considered.some((r) => r.reg === senderReg || isSameOrSubdomain(r.host, senderReg) || (ctx.senderOwnerId && r.owner === ctx.senderOwnerId))) {
    const regs = [...new Set(considered.map((r) => r.reg))].slice(0, 3);
    indicators.push({ id: 'url.sender-domain-mismatch', confidence: 0.6, evidence: [`Tautan menuju ${regs.join(', ')} tetapi pengirimnya @${senderReg}`] });
  }

  const urls = records.map((r) => ({
    display: defangUrl(r.href, 160),
    host: defangUrl(r.host || '', 80),
    reg: r.reg,
    rawHref: r.href,
    kinds: r.kinds,
    text: safeText(r.text, 80),
    flags: r.flags.map((f) => ({ id: FLAG_TO_ID[f.flag], conf: f.conf, detail: safeText(f.detail, 200) })).filter((f) => f.id),
    chain: r.chain || null,
  }));

  return { indicators, urls };
}
