/**
 * Email content analysis.
 *
 * Language indicators are intentionally weak on their own: the risk engine
 * caps content-only scores and only escalates when language is CORRELATED with
 * sender, link, attachment or authentication evidence.
 *
 * Patterns cover English and Indonesian. Matching runs on a normalised copy of
 * the text (lower-case, diacritics stripped, look-alike letters mapped to
 * Latin) so Cyrillic/Greek substitutions do not evade detection. Matches that
 * are negated nearby ("we will NEVER ask you to enter your password") are
 * ignored to avoid flagging legitimate security notices.
 */

import { confusableSkeleton, parseUrlSafe, getRegistrableDomain, normalizeName } from './domain-utils.js';
import { BRANDS } from './data/brands.js';
import { isOfficialDomain, mixedScriptTokens } from './lookalike.js';
import { safeText, snippetAround, defangUrl } from './sanitize.js';

const NEGATION = /(?:\bdo not\b|\bdon't\b|\bdont\b|\bnever\b|\bjangan\b|\btidak pernah\b|\bwon't\b|\bwill not\b|\bwould not\b|\bshould not\b|\bshouldn't\b|\bavoid\b|\bhindari\b|\bnot to\b)/;

/** group -> { base, step, negation, patterns:[[label, regex]] } */
const GROUPS = {
  urgency: {
    base: 0.5, step: 0.17, negation: false,
    patterns: [
      ['Mendesak / segera', /\b(?:urgent(?:ly)?|immediate(?:ly)?|asap|right away|act now|without delay|as soon as possible)\b/g],
      ['Batas waktu dalam jam/hari', /\bwithin\s+(?:the\s+next\s+)?\d{1,3}\s*(?:hours?|hrs?|minutes?|mins?|days?)\b/g],
      ['Segera kedaluwarsa', /\b(?:expires?|expiring)\s+(?:today|soon|tonight|in\s+\d{1,3})/g],
      ['Peringatan terakhir', /\b(?:final|last)\s+(?:notice|warning|reminder|chance|attempt)\b/g],
      ['Wajib bertindak', /\b(?:immediate\s+)?(?:action|attention|response)\s+(?:is\s+)?(?:required|needed|necessary)\b/g],
      ['Waktu terbatas', /\b(?:limited|short)\s+time\b|\bbefore it's too late\b/g],
      ['Desakan waktu (bahasa Indonesia)', /\b(?:segera|mendesak|sekarang juga|secepatnya|batas waktu|peringatan terakhir|kedaluwarsa|kadaluarsa|dalam\s+\d{1,3}\s*(?:jam|menit|hari))\b/g],
    ],
  },
  threat: {
    base: 0.55, step: 0.17, negation: false,
    patterns: [
      ['Akun akan diblokir/ditutup', /\b(?:account|access|service|card|profile|mailbox)\b[^.\n]{0,40}\b(?:will be|has been|have been|is|was|may be)\s+(?:suspended|locked|disabled|terminated|closed|restricted|deactivated|limited|blocked|cancell?ed|deleted)\b/g],
      ['Ancaman menangguhkan/menutup akun', /\b(?:suspend|terminate|close|lock|disable|deactivate|block|delete)\w*\s+(?:your|the)\s+(?:account|access|service|card|mailbox)\b/g],
      ['Tindakan hukum / denda', /\blegal action\b|\bwill be (?:reported|prosecuted|arrested)\b|\bpenalt(?:y|ies)\b|\bcriminal charges\b/g],
      ['Aktivitas tidak sah / mencurigakan', /\b(?:unauthori[sz]ed|suspicious|unusual)\s+(?:activity|access|login|sign-?in|transaction|attempt)\b/g],
      ['Pelanggaran keamanan', /\bsecurity\s+(?:breach|incident|violation)\b|\b(?:account|data)\s+(?:has been\s+)?compromised\b/g],
      ['Kehilangan permanen', /\bpermanently\s+(?:deleted|closed|disabled|lost)\b/g],
      ['Ancaman (bahasa Indonesia)', /\b(?:akun|rekening|kartu)\b[^.\n]{0,40}\b(?:akan\s+)?(?:diblokir|dibekukan|ditutup|dinonaktifkan|ditangguhkan|dibatasi|dihapus)\b|\baktivitas\s+(?:mencurigakan|tidak\s+biasa)\b|\btindakan\s+hukum\b|\bdenda\b|\bsanksi\b/g],
    ],
  },
  financial: {
    base: 0.55, step: 0.15, negation: true,
    patterns: [
      ['Transfer bank', /\b(?:wire|bank)\s+transfer\b/g],
      ['Permintaan kirim / bayar dana', /\b(?:transfer|send|remit|pay|wire)\b[^.\n]{0,30}\b(?:funds?|payment|amount|usd|idr|eur|\$\s?\d|rp\.?\s?\d)/g],
      ['Perubahan data rekening', /\b(?:change|update|new|revised)\b[^.\n]{0,25}\b(?:bank|banking|payment|account)\s+(?:details|information|number|account|instructions)\b/g],
      ['Kartu hadiah', /\b(?:gift\s*cards?|itunes cards?|google play cards?|steam cards?|vouchers? codes?)\b/g],
      ['Pembayaran kripto', /\b(?:bitcoin|btc|ethereum|usdt|crypto(?:currency)?\s+wallet)\b/g],
      ['Tagihan / pembayaran tertunggak', /\binvoice\b[^.\n]{0,40}\b(?:overdue|unpaid|past due|outstanding)\b|\bpayment\s+(?:is\s+)?(?:overdue|failed|declined|required|pending)\b/g],
      ['Pengembalian dana / klaim', /\b(?:refund|reimbursement|rebate)\b[^.\n]{0,40}\b(?:claim|pending|eligible|available|waiting)\b/g],
      ['Biaya untuk melepas barang', /\b(?:processing|customs|delivery|shipping|clearance|admin(?:istration)?)\s+(?:fee|charge|duty|tax)\b/g],
      ['Permintaan pembayaran (bahasa Indonesia)', /\b(?:transfer|kirim|bayar|setor)\w*\b[^.\n]{0,30}\b(?:rekening|dana|uang|biaya|tagihan|rp\.?\s?\d)|\b(?:ubah|ganti|perbarui)\b[^.\n]{0,25}\b(?:rekening|nomor rekening|data bank)\b|\btagihan\b[^.\n]{0,30}\b(?:belum dibayar|jatuh tempo|tertunggak)\b|\bbiaya\s+(?:admin|administrasi|pengiriman|bea cukai)\b/g],
    ],
  },
  credential: {
    base: 0.8, step: 0.1, negation: true,
    patterns: [
      ['Meminta kata sandi / kode / kartu', /\b(?:enter|provide|confirm|verify|update|submit|re-?enter|send|reply with|type)\b[^.\n]{0,40}\b(?:password|passcode|pin|otp|one[- ]time (?:code|password)|verification code|security code|authentication code|cvv|cvc|card number|credit card|debit card|social security|ssn|login (?:details|credentials)|username and password|account (?:number|credentials)|credentials)\b/g],
      ['Diminta masuk (login) untuk menyelesaikan masalah', /\b(?:log ?in|sign ?in)\b[^.\n]{0,30}\bto\s+(?:confirm|verify|view|review|avoid|restore|secure|unlock|resolve|keep|continue|cancel|dispute)\b/g],
      ['Diminta klik untuk masuk / verifikasi', /\b(?:click|tap|follow)\b[^.\n]{0,30}\b(?:to|and)\b[^.\n]{0,20}\b(?:log ?in|sign ?in|verify|confirm|update|validate|unlock|restore)\b/g],
      ['Permintaan data login (bahasa Indonesia)', /\b(?:masukkan|berikan|kirim|konfirmasi|verifikasi|perbarui|update)\b[^.\n]{0,40}\b(?:password|kata sandi|sandi|pin|otp|kode (?:verifikasi|otp|keamanan)|cvv|nomor kartu|data (?:pribadi|login)|username)\b/g],
    ],
  },
  passwordReset: {
    base: 0.5, step: 0.2, negation: true,
    patterns: [
      ['Reset / ganti kata sandi', /\b(?:reset|change|update|recover)\s+(?:your\s+)?password\b/g],
      ['Kata sandi kedaluwarsa', /\bpassword\s+(?:reset|recovery|will\s+expire|expires?|expired|expiration|has\s+expired|is\s+about\s+to\s+expire)\b/g],
      ['Pertahankan kata sandi saat ini', /\b(?:keep|retain)\s+(?:your\s+)?(?:current\s+)?password\b/g],
      ['Reset kata sandi (bahasa Indonesia)', /\b(?:reset|ganti|ubah|atur ulang)\s+(?:kata sandi|password)\b|\bkata sandi\s+(?:anda\s+)?(?:akan\s+)?(?:kedaluwarsa|kadaluarsa)\b/g],
    ],
  },
  verification: {
    base: 0.6, step: 0.15, negation: true,
    patterns: [
      ['Verifikasi / konfirmasi akun', /\b(?:verify|confirm|validate|re-?verify|re-?activate|reactivate|restore|unlock|secure)\s+(?:your\s+)?(?:account|identity|email|mailbox|profile|information|details|access|payment (?:method|information)|billing (?:information|details))\b/g],
      ['Verifikasi / peninjauan akun', /\baccount\s+(?:verification|validation|review|update|suspension|restriction|limitation)\b/g],
      ['Perbarui data tagihan', /\b(?:update|confirm)\s+(?:your\s+)?(?:billing|payment|account|personal)\s+(?:information|details|info)\b/g],
      ['Klaim "catatan kami menunjukkan"', /\bour records (?:indicate|show)\b/g],
      ['Verifikasi (bahasa Indonesia)', /\b(?:verifikasi|konfirmasi|validasi|aktivasi|aktifkan|perbarui)\s+(?:akun|identitas|data|rekening|nomor|email)\b/g],
    ],
  },
  social: {
    base: 0.5, step: 0.2, negation: false,
    patterns: [
      ['Meminta dirahasiakan', /\b(?:keep (?:this|it) (?:confidential|secret|private)|don't (?:tell|share|discuss)|strictly confidential|between us|do not (?:discuss|share) this)\b/g],
      ['Pembuka penipuan penyamaran atasan', /\b(?:i'm|i am) (?:currently )?(?:in a meeting|travell?ing|unavailable)\b|\bare you (?:available|at your desk)\b|\bneed a (?:quick )?favou?r\b|\bi need you to\b[^.\n]{0,40}\b(?:purchase|buy|handle|process|transfer)\b/g],
      ['Hadiah / undian', /\byou(?:'ve| have) (?:been selected|won)\b|\bcongratulations\b[^.\n]{0,40}\b(?:winner|won|selected|prize|reward)\b|\blottery\b|\binheritance\b|\bunclaimed (?:funds|package)\b|\bclaim your (?:prize|reward|gift|refund)\b|\bfree (?:gift|iphone|voucher)\b/g],
      ['Pengiriman gagal', /\b(?:package|parcel|shipment|delivery)\b[^.\n]{0,40}\b(?:could not|couldn't|unable to|failed|on hold|held)\b/g],
      ['Dukungan teknis / akses jarak jauh', /\b(?:anydesk|teamviewer|remote (?:access|desktop))\b|\b(?:call|contact)\b[^.\n]{0,30}\b(?:support|helpdesk|technician)\b[^.\n]{0,30}\+?\d[\d\s().-]{7,}/g],
      ['Umpan (bahasa Indonesia)', /\bselamat\b[^.\n]{0,40}\b(?:menang|terpilih|pemenang)\b|\banda (?:telah )?(?:terpilih|memenangkan)\b|\bklaim hadiah\b|\bhadiah (?:undian|gratis)\b|\b(?:paket|barang|kiriman)\b[^.\n]{0,40}\b(?:tertahan|gagal|tidak dapat dikirim|ditahan)\b/g],
    ],
  },
  greeting: {
    base: 0.7, step: 0, negation: false,
    patterns: [
      ['Sapaan umum', /^(?:dear|hello|hi|greetings)[ ,]+(?:valued\s+)?(?:customer|user|client|member|account holder|sir\/madam|sir or madam|email user|beneficiary|friend|applicant)\b|\b(?:pelanggan (?:yth|yang terhormat)|yth\.? (?:pelanggan|nasabah|pengguna))\b/gm],
    ],
  },
  qr: {
    base: 0.7, step: 0, negation: false,
    patterns: [['Diminta memindai kode QR', /\bscan\b[^.\n]{0,30}\bqr\b|\bqr\s*code\b[^.\n]{0,40}\b(?:scan|authenticate|verify|log ?in|sign ?in)\b/g]],
  },
  archivePassword: {
    base: 0.8, step: 0, negation: false,
    patterns: [['Kata sandi arsip', /\bpassword\b[^.\n]{0,30}\b(?:is|:)\s*["']?[\w@#$%!-]{3,24}["']?[^.\n]{0,60}\b(?:zip|archive|attached|attachment|file|open|extract|unzip)\b|\b(?:zip|archive|attached|attachment)\b[^.\n]{0,60}\bpassword\s*(?:is|:)\s*\S+/g]],
  },
};

function normalizeText(text) {
  return confusableSkeleton(String(text ?? '').replace(/[‘’ʼ]/g, "'"))
    .replace(/\s+/g, ' ');
}

function scanGroup(norm, def) {
  const hits = [];
  const seen = new Set();
  for (const [label, re] of def.patterns) {
    re.lastIndex = 0;
    let m;
    let guard = 0;
    while ((m = re.exec(norm)) && guard++ < 25) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      if (def.negation) {
        const before = norm.slice(Math.max(0, m.index - 55), m.index + Math.min(12, m[0].length));
        if (NEGATION.test(before)) continue;
      }
      if (!seen.has(label)) {
        seen.add(label);
        hits.push({ label, mark: m[0], snippet: snippetAround(norm, m.index, m[0].length, 30) });
      }
      break;
    }
  }
  return hits;
}

function groupConfidence(def, hits, boost = 0) {
  if (!hits.length) return 0;
  return Math.min(1, def.base + def.step * (hits.length - 1) + boost);
}

const evidenceOf = (hits, max = 4) => hits.slice(0, max).map((h) => `${h.label}: “${h.snippet}”`);

/**
 * @param {object} email normalised payload (see engine.js)
 * @param {{trustedDomains?:string[], senderHost?:string}} ctx
 */
export function analyzeContent(email, ctx = {}) {
  const indicators = [];
  const raw = String(email.text || '');
  const subject = String(email.subject || '');
  const norm = normalizeText(`${subject}\n${raw}`);
  const linkCount = (email.links || []).filter((l) => !/^(?:mailto|tel|sms):/i.test(l.href || '')).length;
  const attCount = (email.attachments || []).length;
  const linkBoost = linkCount ? 0.1 : 0;

  const results = {};
  for (const [key, def] of Object.entries(GROUPS)) {
    // the greeting only counts in the visible body, not the subject
    results[key] = scanGroup(key === 'greeting' ? normalizeText(raw.slice(0, 400)) : norm, def);
  }
  const R = results;

  const push = (id, key, boost = 0, extraEvidence = []) => {
    const hits = R[key];
    if (!hits.length) return;
    indicators.push({ id, confidence: groupConfidence(GROUPS[key], hits, boost), evidence: [...evidenceOf(hits), ...extraEvidence], marks: hits.map((x) => x.mark) });
  };

  push('content.urgency', 'urgency', linkBoost * 0.5);
  push('content.threat', 'threat');
  push('content.financial-request', 'financial', attCount ? 0.05 : 0);
  push('content.credential-harvest', 'credential', linkBoost);
  push('content.password-reset', 'passwordReset', linkBoost);
  push('content.account-verification', 'verification', linkBoost);
  push('content.social-engineering', 'social');
  push('content.generic-greeting', 'greeting');
  push('content.qr-code-lure', 'qr');
  if (attCount) push('content.archive-password-hint', 'archivePassword');

  const lureHit = ['credential', 'passwordReset', 'verification', 'financial', 'threat'].some((k) => R[k].length);

  /* ---- brand referenced in text but unrelated sender and links ---- */
  const senderHost = ctx.senderHost || '';
  const trusted = (ctx.trustedDomains || []).map((d) => getRegistrableDomain(d));
  const senderReg = senderHost ? getRegistrableDomain(senderHost) : '';
  if (lureHit && !trusted.includes(senderReg)) {
    const bodyN = ` ${normalizeName(raw.slice(0, 20000))} `;
    const subjN = ` ${normalizeName(subject)} `;
    const linkHosts = (email.links || []).map((l) => parseUrlSafe(l.href)?.hostname).filter(Boolean);
    let best = null;
    for (const brand of BRANDS) {
      if (senderHost && isOfficialDomain(brand, senderHost)) continue;
      for (const alias of brand.aliases || []) {
        const a = normalizeName(alias);
        if (!a || a.length < 4) continue;
        const needle = ` ${a} `;
        const count = bodyN.split(needle).length - 1;
        const inSubject = subjN.includes(needle);
        if (count >= 2 || inSubject) {
          if (linkHosts.some((h) => isOfficialDomain(brand, h))) continue;
          const score = count + (inSubject ? 3 : 0);
          if (!best || score > best.score) best = { brand, alias, count, inSubject, score };
        }
      }
    }
    if (best) {
      indicators.push({
        id: 'content.brand-mismatch', confidence: best.inSubject ? 0.85 : 0.7,
        evidence: [`${best.brand.name} disebut${best.inSubject ? ' di subjek' : ` ${best.count}×`} bersama permintaan terkait akun/pembayaran, tetapi pengirimnya @${senderReg || 'tidak diketahui'} dan tidak ada tautan ke domain ${best.brand.name}`],
        data: { brand: best.brand.id },
      });
    }
  }

  /* ---- obfuscation: mixed scripts, invisible characters ---- */
  const mixed = mixedScriptTokens(`${subject} ${raw}`);
  const zw = email.meta?.zeroWidth || 0;
  const bidi = email.meta?.bidi || 0;
  const obf = [];
  let obfConf = 0;
  if (mixed.length) { obf.push(`Kata dengan campuran huruf Latin dan huruf yang tampak mirip: ${mixed.slice(0, 4).map((t) => `"${safeText(t, 30)}"`).join(', ')}`); obfConf = Math.max(obfConf, 0.85); }
  if (zw >= 8) { obf.push(`${zw} karakter tak terlihat (zero-width) di dalam teks`); obfConf = Math.max(obfConf, 0.6); }
  if (bidi > 0) { obf.push(`${bidi} karakter pengubah arah tulisan di dalam teks`); obfConf = Math.max(obfConf, 0.7); }
  if (obf.length) indicators.push({ id: 'content.obfuscated-text', confidence: obfConf, evidence: obf });

  /* ---- HTML structure ---- */
  const flags = email.htmlFlags || null;
  if (flags) {
    const hidden = flags.hiddenText || [];
    if (hidden.length) {
      const total = hidden.reduce((n, h) => n + (h.text || '').length, 0);
      const hiddenNorm = normalizeText(hidden.map((h) => h.text).join(' '));
      const lures = ['urgency', 'threat', 'financial', 'credential', 'verification', 'social']
        .flatMap((k) => scanGroup(hiddenNorm, GROUPS[k]));
      const conf = lures.length ? 0.95 : total >= 120 ? 0.6 : 0.25;
      indicators.push({
        id: 'content.hidden-text', confidence: conf,
        evidence: [
          ...hidden.slice(0, 3).map((h) => `Disembunyikan lewat ${h.reason}: “${safeText(h.text, 90)}”`),
          ...(lures.length ? [`Teks tersembunyi berisi bahasa pancingan (${lures.slice(0, 2).map((l) => l.label).join(', ')})`] : []),
        ],
      });
    }

    const html = [];
    let htmlConf = 0;
    if (flags.iframes) { html.push(`${flags.iframes} elemen <iframe>`); htmlConf = Math.max(htmlConf, 0.85); }
    if (flags.scripts) { html.push(`${flags.scripts} elemen <script>`); htmlConf = Math.max(htmlConf, 0.8); }
    if (flags.objects) { html.push(`${flags.objects} elemen <object>/<embed>`); htmlConf = Math.max(htmlConf, 0.8); }
    if (flags.metaRefresh) { html.push(`<meta http-equiv="refresh"> mengalihkan ke ${defangUrl(flags.metaRefresh, 90)}`); htmlConf = Math.max(htmlConf, 0.8); }
    if (flags.baseHref) { html.push(`<base href> diarahkan ke ${defangUrl(flags.baseHref, 90)}`); htmlConf = Math.max(htmlConf, 0.6); }
    if (flags.eventHandlers) { html.push(`${flags.eventHandlers} penangan peristiwa inline (onclick, onload ...)`); htmlConf = Math.max(htmlConf, 0.6); }
    if (flags.svgScripts) { html.push('Skrip di dalam SVG yang disematkan'); htmlConf = Math.max(htmlConf, 0.9); }
    if (html.length) indicators.push({ id: 'content.suspicious-html', confidence: htmlConf, evidence: html });

    const forms = flags.forms || [];
    const pwForms = forms.filter((f) => f.hasPassword);
    const sensitiveFields = forms.filter((f) => f.sensitiveFields?.length);
    if (pwForms.length || flags.looseSecretInputs) {
      indicators.push({
        id: 'content.password-field', confidence: 1,
        evidence: [pwForms.length ? `Formulir dengan kolom kata sandi mengirim data ke ${defangUrl(pwForms[0].action || '(halaman yang sama)', 90)}` : `${flags.looseSecretInputs} kolom kata sandi di luar formulir`],
      });
    }
    const otherForms = forms.filter((f) => !f.hasPassword);
    if (otherForms.length) {
      const f = otherForms[0];
      const insecure = /^http:/i.test(f.action || '');
      indicators.push({
        id: 'content.form-element',
        confidence: sensitiveFields.length ? 0.9 : insecure || f.external ? 0.8 : 0.6,
        evidence: [`Formulir (${f.method || 'GET'}) mengirim data ke ${defangUrl(f.action || '(tidak ditentukan)', 90)}${f.sensitiveFields?.length ? ` dengan kolom: ${f.sensitiveFields.slice(0, 4).join(', ')}` : ''}`],
      });
    }

    if (flags.imageOnly && linkCount) {
      indicators.push({ id: 'content.image-only', confidence: 0.6, evidence: [`Hampir tanpa teks terlihat (${flags.visibleTextLength ?? 0} karakter), tetapi ada ${flags.imageCount || 'satu atau lebih'} gambar dan ${linkCount} tautan`] });
    }
  }

  return {
    indicators,
    summary: {
      lureHit,
      groups: Object.fromEntries(Object.entries(R).map(([k, v]) => [k, v.length])),
    },
  };
}
