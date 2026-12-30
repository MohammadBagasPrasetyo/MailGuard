/**
 * Sender analysis: display-name spoofing, address & domain reputation signals,
 * Reply-To / Return-Path consistency, lookalike and IDN domains.
 */

import { FREEMAIL_DOMAINS, SUSPICIOUS_TLDS, ESP_DOMAINS, ROLE_WORDS, EXEC_TITLES } from './data/lists.js';
import { BRANDS } from './data/brands.js';
import {
  normalizeHost, getRegistrableDomain, getSubdomainLabels, getTld, isIPAddress, isPrivateSuffixHost,
  looksRandom, getBrandLabel, toUnicodeHost, scriptsOf, normalizeName, isSameOrSubdomain,
} from './domain-utils.js';
import { hasPunycodeLabel } from './punycode.js';
import { detectLookalike, brandsInName, findOwnerBrand, isOfficialDomain } from './lookalike.js';
import { emailDomain, isValidEmail } from './mime-utils.js';
import { safeText } from './sanitize.js';

const DOMAIN_IN_TEXT = /\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}))\b/gi;
const EMAIL_IN_TEXT = /[a-z0-9._%+-]{1,64}@((?:[a-z0-9-]+\.)+[a-z]{2,24})/gi;

function isTrusted(host, trusted) {
  const reg = getRegistrableDomain(host);
  return trusted.some((d) => getRegistrableDomain(d) === reg);
}

function isEspOrFreemail(reg) {
  return ESP_DOMAINS.has(reg) || FREEMAIL_DOMAINS.has(reg);
}

/**
 * @param {{from:{name,email}, replyTo:[], returnPath:string|null}} email
 * @param {{trustedDomains?:string[], protectedDomains?:string[], blocklist?:string[]}} ctx
 */
export function analyzeSender(email, ctx = {}) {
  const trusted = ctx.trustedDomains || [];
  const indicators = [];
  const from = email.from || { name: '', email: '' };
  const addr = String(from.email || '').toLowerCase();
  const name = String(from.name || '');
  const host = normalizeHost(emailDomain(addr));
  const reg = host ? getRegistrableDomain(host) : '';
  const info = { address: addr, name, domain: reg, host, isFreemail: false, owner: null, domainFlags: [] };

  /* ---- invalid / missing ---- */
  if (!addr || !isValidEmail(addr)) {
    indicators.push({
      id: 'sender.invalid-sender', confidence: addr ? 0.9 : 0.6,
      evidence: [addr ? `"${safeText(addr, 80)}" bukan alamat email yang valid` : 'Alamat pengirim tidak dapat ditentukan'],
    });
    if (!host) return { indicators, info };
  }

  /* ---- user blocklist ---- */
  const blocklist = (ctx.blocklist || []).map((d) => String(d).toLowerCase());
  if (reg && blocklist.some((d) => reg === getRegistrableDomain(d) || host === d)) {
    indicators.push({ id: 'sender.user-blocklisted', confidence: 1, evidence: [`Domain pengirim "${reg}" ada di daftar blokir Anda`] });
  }

  const trustedSender = isTrusted(host, trusted);

  /* ---- imported threat lists (your own trusted-domain list wins over a feed) ---- */
  const iocHit = !trustedSender && ctx.ioc?.matchDomain(host);
  if (iocHit) {
    indicators.push({ id: 'sender.ioc-match', confidence: 1, evidence: [`Domain pengirim "${safeText(iocHit.entry, 80)}" tercantum di daftar ancaman "${safeText(iocHit.list, 60)}"`] });
  }

  const isFree = FREEMAIL_DOMAINS.has(reg);
  info.isFreemail = isFree;
  const owner = findOwnerBrand(host);
  info.owner = owner?.id || null;

  /* ---- display name impersonation ---- */
  let brandImpersonation = false;
  if (name && !trustedSender) {
    const nameBrands = brandsInName(name);
    for (const { brand, alias } of nameBrands) {
      if (isOfficialDomain(brand, host)) continue;
      brandImpersonation = true;
      const asWholeName = normalizeName(name) === normalizeName(alias);
      indicators.push({
        id: 'sender.display-name-impersonation',
        confidence: isFree ? 0.95 : asWholeName ? 0.9 : 0.75,
        evidence: [`Nama tampilan "${safeText(name, 80)}" menyamar sebagai ${brand.name}, tetapi alamat pengirimnya @${reg}`],
        data: { brand: brand.id },
      });
      break;
    }

    /* display name contains an email address / domain different from the real one */
    const found = new Set();
    let m;
    EMAIL_IN_TEXT.lastIndex = 0;
    while ((m = EMAIL_IN_TEXT.exec(name))) found.add(getRegistrableDomain(m[1].toLowerCase()));
    DOMAIN_IN_TEXT.lastIndex = 0;
    while ((m = DOMAIN_IN_TEXT.exec(name))) {
      const d = m[1].toLowerCase();
      // only well-known TLDs: avoids "J.Smith" / "Dr.Watson" being read as domains
      if (/\.(?:com|net|org|io|co|id|info|biz|us|uk|de|xyz|app|dev|gov|edu|ru|cn|top|online|site|shop|me|ai|tv|fr|jp|au|ca|in|sg|my)$/.test(d)) found.add(getRegistrableDomain(d));
    }
    const mismatched = [...found].filter((d) => d && d !== reg);
    if (mismatched.length) {
      indicators.push({
        id: 'sender.display-name-email-mismatch', confidence: 0.95,
        evidence: [`Nama tampilan memuat "${mismatched[0]}", tetapi pesan dikirim dari @${reg || 'tidak diketahui'}`],
      });
    }
  }

  /* ---- executive / authority with free-mail ---- */
  const normName = ` ${normalizeName(name)} `;
  if (name && isFree) {
    const exec = EXEC_TITLES.find((t) => normName.includes(` ${t.trim()} `));
    if (exec) {
      indicators.push({ id: 'sender.executive-impersonation', confidence: 0.75, evidence: [`Nama tampilan "${safeText(name, 80)}" memakai jabatan "${exec.trim()}", tetapi pengirim memakai ${reg}`] });
    }
    const role = ROLE_WORDS.find((w) => normName.includes(` ${w} `));
    if (role && !brandImpersonation) {
      indicators.push({ id: 'sender.freemail-authority', confidence: 0.8, evidence: [`Nama tampilan "${safeText(name, 80)}" terkesan resmi ("${role}"), tetapi dikirim dari ${reg}`] });
    }
  }

  /* ---- sender domain analysis ---- */
  if (host && !trustedSender) {
    const look = detectLookalike(host, { protectedDomains: ctx.protectedDomains, trustedDomains: trusted });
    if (look && !owner) {
      indicators.push({
        id: 'sender.lookalike-domain', confidence: look.confidence,
        evidence: [`${reg} → ${look.brand.name}: ${look.detail}`],
        data: { brand: look.brand.id, technique: look.technique },
      });
    }

    const flags = [];
    const unicodeHost = toUnicodeHost(host);
    const hasIdn = hasPunycodeLabel(host) || /[^\x00-\x7F]/.test(host);
    if (hasIdn) {
      const scripts = scriptsOf(unicodeHost.replace(/[\d.-]/g, ''));
      const mixed = scripts.size > 1;
      const conf = mixed ? 0.95 : look?.technique === 'homoglyph' ? 0.9 : 0.55;
      indicators.push({
        id: 'sender.idn-homograph', confidence: conf,
        evidence: [`Domain "${safeText(host, 80)}" terbaca sebagai "${safeText(unicodeHost, 80)}"${mixed ? ` dan mencampur aksara (${[...scripts].join(' + ')})` : ''}`],
      });
    }
    if (isIPAddress(host)) flags.push({ f: 'domain pengirim berupa alamat IP', c: 0.95 });
    const tld = getTld(host);
    if (SUSPICIOUS_TLDS.has(tld)) flags.push({ f: `TLD ".${tld}" sering disalahgunakan`, c: 0.4 });
    const label = getBrandLabel(reg);
    if (!hasIdn && looksRandom(label)) flags.push({ f: `"${label}" tampak dibuat acak`, c: 0.6 });
    if ((label.match(/-/g) || []).length >= 3) flags.push({ f: 'domain memuat banyak tanda hubung', c: 0.4 });
    if (/\d{4,}/.test(label)) flags.push({ f: 'domain memuat deretan angka panjang', c: 0.35 });
    if (getSubdomainLabels(host).length >= 4) flags.push({ f: 'subdomain bertingkat terlalu dalam', c: 0.3 });
    if (isPrivateSuffixHost(host)) flags.push({ f: 'domain milik layanan hosting gratis / tunneling', c: 0.5 });
    if (flags.length) {
      const maxC = Math.max(...flags.map((x) => x.c));
      indicators.push({
        id: 'sender.suspicious-domain', confidence: Math.min(1, maxC + 0.15 * (flags.length - 1)),
        evidence: flags.map((x) => `${reg}: ${x.f}`),
      });
      info.domainFlags = flags.map((x) => x.f);
    }
  }

  /* ---- Reply-To mismatch ---- */
  if (host && !trustedSender) {
    for (const rt of email.replyTo || []) {
      const rtAddr = String(rt.email || '').toLowerCase();
      const rtHost = normalizeHost(emailDomain(rtAddr));
      if (!rtHost) continue;
      const rtReg = getRegistrableDomain(rtHost);
      if (rtReg === reg || isSameOrSubdomain(rtHost, reg) || isSameOrSubdomain(host, rtReg)) continue;
      if (ESP_DOMAINS.has(rtReg) || isTrusted(rtHost, trusted)) continue;
      let conf = 0.7;
      let why = `Balasan akan dikirim ke @${rtReg}, padahal pengirimnya @${reg}`;
      if (FREEMAIL_DOMAINS.has(rtReg) && !isFree) {
        conf = 1;
        why = `Pengirim memakai domain organisasi (@${reg}), tetapi balasan dialihkan ke email gratis @${rtReg}`;
      } else if (isFree && FREEMAIL_DOMAINS.has(rtReg)) {
        conf = 0.45;
        why = `Reply-To (${rtReg}) berbeda dari pengirim email gratis (${reg})`;
      } else if (detectLookalike(rtHost, { protectedDomains: [reg] })) {
        conf = 1;
        why = `Domain Reply-To @${rtReg} meniru domain pengirim @${reg}`;
      }
      indicators.push({ id: 'sender.reply-to-mismatch', confidence: conf, evidence: [why] });
      break;
    }
  }

  /* ---- Return-Path mismatch ---- */
  if (host && email.returnPath && !trustedSender) {
    const rpHost = normalizeHost(emailDomain(email.returnPath));
    if (rpHost) {
      const rpReg = getRegistrableDomain(rpHost);
      if (rpReg !== reg && !isSameOrSubdomain(rpHost, reg) && !isSameOrSubdomain(host, rpReg) && !isTrusted(rpHost, trusted)) {
        const esp = ESP_DOMAINS.has(rpReg) || /(?:^|\.)(bounce|bounces|mail|email|em|smtp|mta)\d*\./.test(rpHost);
        indicators.push({
          id: 'sender.return-path-mismatch', confidence: esp ? 0.25 : 0.6,
          evidence: [`Domain Return-Path "${rpReg}" berbeda dari domain pengirim (From) "${reg}"${esp ? ' (tampaknya layanan pengiriman email)' : ''}`],
        });
      }
    }
  }

  return { indicators, info };
}

export { isEspOrFreemail };
