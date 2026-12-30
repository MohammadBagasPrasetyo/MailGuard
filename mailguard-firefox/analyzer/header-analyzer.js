/**
 * Email authentication & header analysis.
 *
 * MailGuard does NOT re-verify cryptographic signatures or query DNS. It reads
 * the verdicts that the RECEIVING mail server recorded in the
 * Authentication-Results / Received-SPF / ARC-* headers, checks domain
 * alignment itself and examines the Received chain.
 *
 * A PASS is never treated as proof of safety: attackers can pass SPF/DKIM
 * with domains they own. That is why alignment with the visible From domain
 * is evaluated separately.
 */

import { parseHeaderBlock, parseAddressList, emailDomain, decodeMimeWords } from './mime-utils.js';
import { getRegistrableDomain, isPrivateIPv4, isIPv4, normalizeHost } from './domain-utils.js';
import { safeText } from './sanitize.js';

export const RESULT_EXPLANATIONS = {
  spf: {
    pass: 'LULUS - server pengirim diizinkan oleh domain amplop pesan. Ini belum membuktikan alamat pengirim yang terlihat itu asli.',
    fail: 'GAGAL - server pengirim TIDAK diizinkan oleh kebijakan SPF domain. Tanda kuat pemalsuan identitas.',
    softfail: 'GAGAL RINGAN (softfail) - server kemungkinan tidak diizinkan (kebijakan "~all"). Mencurigakan dan sering terlihat pada email palsu.',
    neutral: 'NETRAL - domain tidak menyatakan apa pun tentang server ini.',
    none: 'TIDAK ADA - domain tidak memiliki kebijakan SPF, sehingga tidak ada yang dapat divalidasi.',
    temperror: 'GALAT SEMENTARA - gangguan DNS sementara menghalangi pemeriksaan.',
    permerror: 'GALAT PERMANEN - catatan SPF domain rusak, sehingga tidak dapat diperiksa.',
  },
  dkim: {
    pass: 'LULUS - tanda tangan digital yang sah dari domain penandatangan. Hanya membuktikan domain penandatangan, bukan bahwa domain itu cocok dengan alamat pengirim yang terlihat.',
    fail: 'GAGAL - tanda tangan tidak valid: isi pesan diubah atau tanda tangannya palsu.',
    none: 'TIDAK ADA - pesan tidak memiliki tanda tangan DKIM.',
    neutral: 'NETRAL - tanda tangan ada tetapi tidak dapat divalidasi.',
    policy: 'KEBIJAKAN - tanda tangan ditolak oleh kebijakan server penerima.',
    temperror: 'GALAT SEMENTARA - masalah sementara menghalangi validasi DKIM.',
    permerror: 'GALAT PERMANEN - tanda tangan atau kuncinya rusak.',
  },
  dmarc: {
    pass: 'LULUS - SPF atau DKIM lulus DAN selaras dengan domain pengirim yang terlihat.',
    fail: 'GAGAL - tidak ada SPF maupun DKIM yang lulus dan selaras dengan domain pengirim. Tanda jelas bahwa alamat pengirim mungkin dipalsukan.',
    none: 'TIDAK ADA - domain pengirim tidak memiliki kebijakan DMARC, sehingga pemalsuan domain itu tidak diblokir.',
    bestguesspass: 'PERKIRAAN LULUS (bestguesspass) - tidak ada catatan DMARC; dinilai seolah-olah ada.',
    temperror: 'GALAT SEMENTARA - pemeriksaan DMARC gagal sementara.',
    permerror: 'GALAT PERMANEN - catatan DMARC rusak.',
  },
  arc: {
    pass: 'LULUS - rantai ARC (Authenticated Received Chain) valid, sehingga hasil autentikasi tetap terjaga saat email diteruskan.',
    fail: 'GAGAL - rantai ARC rusak atau dipalsukan.',
    none: 'TIDAK ADA - tidak ada rantai ARC.',
  },
};

/* ------------------------------ Authentication-Results ------------------------------ */

function stripComments(str) {
  return str.replace(/\((?:[^()]|\([^()]*\))*\)/g, ' ');
}

/** Parse one Authentication-Results header value. */
export function parseAuthenticationResults(value) {
  const text = String(value ?? '');
  const comments = [];
  text.replace(/\(((?:[^()]|\([^()]*\))*)\)/g, (_, c) => comments.push(c));
  const clean = stripComments(text);
  const segments = clean.split(';').map((s) => s.trim()).filter(Boolean);
  const authservId = (segments.shift() || '').split(/\s+/)[0].toLowerCase();
  const results = [];
  for (const seg of segments) {
    const m = seg.match(/^([a-z0-9-]+)\s*=\s*([a-z]+)\b/i);
    if (!m) continue;
    const props = {};
    const re = /([a-z0-9-]+\.[a-z0-9._-]+)\s*=\s*("[^"]*"|[^\s;]+)/gi;
    let pm;
    while ((pm = re.exec(seg))) props[pm[1].toLowerCase()] = pm[2].replace(/^"|"$/g, '');
    results.push({ method: m[1].toLowerCase(), result: m[2].toLowerCase(), props, raw: seg });
  }
  // DMARC policy is typically in a comment: (p=REJECT sp=REJECT dis=NONE)
  const policyMatch = comments.join(' ').match(/\bp=(none|quarantine|reject)\b/i);
  const dispMatch = comments.join(' ').match(/\bdis=(none|quarantine|reject)\b/i);
  return { authservId, results, dmarcPolicy: policyMatch?.[1]?.toLowerCase() || null, dmarcDisposition: dispMatch?.[1]?.toLowerCase() || null };
}

function domainOfValue(v) {
  const s = String(v ?? '').trim().toLowerCase().replace(/^@/, '');
  if (!s) return '';
  return s.includes('@') ? s.split('@').pop() : s;
}

function sameOrg(a, b) {
  if (!a || !b) return false;
  return getRegistrableDomain(a) === getRegistrableDomain(b);
}

/* ------------------------------ Received chain ------------------------------ */

function parseReceivedHop(value) {
  const v = String(value);
  const semi = v.lastIndexOf(';');
  const ts = semi >= 0 ? Date.parse(v.slice(semi + 1).trim().replace(/\s*\([^)]*\)\s*$/, '')) : NaN;
  const fromM = v.match(/\bfrom\s+(\S+)/i);
  const byM = v.match(/\bby\s+(\S+)/i);
  const ips = [];
  const ipRe = /[[(]\s*(?:IPv6:)?([0-9a-f:.]{3,45})\s*[\])]/gi;
  let m;
  while ((m = ipRe.exec(v))) {
    const ip = m[1];
    if (isIPv4(ip) || (ip.includes(':') && /^[0-9a-f:.]+$/i.test(ip))) ips.push(ip);
  }
  return {
    from: safeText(fromM?.[1] || '', 120),
    by: safeText(byM?.[1] || '', 120),
    ips,
    ts: Number.isFinite(ts) ? ts : null,
  };
}

function isPublicIp(ip) {
  if (isIPv4(ip)) return !isPrivateIPv4(ip);
  const low = ip.toLowerCase();
  return !(low === '::1' || low.startsWith('fe80') || low.startsWith('fc') || low.startsWith('fd'));
}

export function analyzeReceivedChain(values) {
  const hops = values.map(parseReceivedHop);
  const anomalies = [];
  // Received headers are newest-first; walk oldest -> newest
  const chrono = [...hops].reverse();
  let prev = null;
  chrono.forEach((hop, i) => {
    if (hop.ts && prev && hop.ts < prev - 10 * 60 * 1000) {
      anomalies.push(`lompatan ke-${i + 1} bertanggal ${Math.round((prev - hop.ts) / 60000)} menit lebih awal dari lompatan sebelumnya`);
    }
    if (hop.ts) prev = hop.ts;
  });
  const helos = hops.filter((h) => /^(localhost|\[?127\.0\.0\.1\]?)$/i.test(h.from));
  if (helos.length && hops.length > 1 && !/^(localhost)$/i.test(hops[0].from)) anomalies.push('ada lompatan server yang menyebut dirinya "localhost"');
  const originIp = chrono.flatMap((h) => h.ips).find(isPublicIp) || null;
  return { hops: hops.length, hopDetails: hops.slice(0, 20).map(({ from, by, ts }) => ({ from, by, ts })), originIp, anomalies };
}

/* ------------------------------ main ------------------------------ */

/**
 * @param {string|null} rawHeaders
 * @returns {{available:boolean, from, replyTo, returnPath, authentication, received, indicators:[], entities:{ips:string[]}}}
 */
export function analyzeHeaders(rawHeaders, opts = {}) {
  const empty = {
    available: false, from: null, replyTo: null, returnPath: null,
    authentication: { available: false, spf: null, dkim: [], dmarc: null, arc: null, alignment: null, notes: ['Header pesan tidak tersedia, sehingga hasil autentikasi tidak dapat diperiksa.'] },
    received: null, indicators: [], entities: { ips: [] },
  };
  if (!rawHeaders || typeof rawHeaders !== 'string' || rawHeaders.length < 20) return empty;
  const hdr = parseHeaderBlock(rawHeaders.slice(0, 200000));
  if (!hdr.list.length) return empty;

  const fromList = parseAddressList(hdr.get('from') || '');
  const from = fromList[0] || null;
  const replyTo = parseAddressList(hdr.get('reply-to') || '').filter((a) => a.email || a.raw);
  const returnPathRaw = hdr.get('return-path');
  const returnPath = returnPathRaw != null ? returnPathRaw.replace(/[<>\s]/g, '').toLowerCase() : null;
  const fromDomain = emailDomain(from?.email || '');

  /* ---- A-R: topmost header = most recently added by the final receiver ---- */
  const arValues = hdr.getAll('authentication-results');
  const parsedAr = arValues.map(parseAuthenticationResults);
  const primary = parsedAr[0] || null;
  const multiAuthserv = new Set(parsedAr.map((p) => p.authservId)).size > 1;

  const methodResults = (method) => (primary?.results || []).filter((r) => r.method === method);

  // SPF
  let spf = null;
  const spfAr = methodResults('spf')[0];
  const receivedSpf = hdr.get('received-spf');
  if (spfAr) {
    spf = {
      result: spfAr.result,
      domain: domainOfValue(spfAr.props['smtp.mailfrom'] || spfAr.props['smtp.helo'] || ''),
      source: 'Authentication-Results',
    };
  } else if (receivedSpf) {
    const rm = receivedSpf.match(/^\s*([a-z]+)/i);
    const env = receivedSpf.match(/envelope-from=([^;\s]+)/i);
    if (rm) spf = { result: rm[1].toLowerCase(), domain: domainOfValue(env?.[1] || ''), source: 'Received-SPF' };
  }
  if (spf && !spf.domain && returnPath) spf.domain = domainOfValue(returnPath);

  // DKIM
  const dkim = methodResults('dkim').map((r) => ({
    result: r.result,
    domain: domainOfValue(r.props['header.d'] || r.props['header.i'] || ''),
    selector: r.props['header.s'] || '',
  }));
  const sigDomains = hdr.getAll('dkim-signature').map((v) => (v.match(/\bd=([^;\s]+)/i) || [])[1]).filter(Boolean);

  // DMARC
  let dmarc = null;
  const dmarcAr = methodResults('dmarc')[0];
  if (dmarcAr) {
    dmarc = {
      result: dmarcAr.result,
      headerFrom: domainOfValue(dmarcAr.props['header.from'] || ''),
      policy: primary.dmarcPolicy,
      disposition: primary.dmarcDisposition,
    };
  }

  // ARC
  let arc = null;
  const arcAr = methodResults('arc')[0];
  const arcSeals = hdr.getAll('arc-seal');
  const arcResults = hdr.getAll('arc-authentication-results');
  const arcCv = (arcSeals[0]?.match(/\bcv=(none|pass|fail)/i) || [])[1]?.toLowerCase();
  if (arcAr || arcCv || arcSeals.length) {
    arc = { result: arcAr?.result || arcCv || 'none', instances: arcSeals.length, forwarded: arcSeals.length > 0 };
  }

  /* ---- alignment (relaxed) ---- */
  const spfPass = spf?.result === 'pass';
  const spfAligned = !!(spfPass && sameOrg(spf.domain, fromDomain));
  const dkimPassing = dkim.filter((d) => d.result === 'pass');
  const dkimAligned = dkimPassing.some((d) => sameOrg(d.domain, fromDomain));
  const alignment = {
    fromDomain,
    spfAligned,
    dkimAligned,
    anyPassing: spfPass || dkimPassing.length > 0,
    aligned: spfAligned || dkimAligned,
  };

  /* ---- received chain ---- */
  const receivedValues = hdr.getAll('received');
  const received = receivedValues.length ? analyzeReceivedChain(receivedValues) : null;

  /* ---- build indicators ---- */
  const indicators = [];
  const hasAuthData = !!(spf || dkim.length || dmarc || arc);
  const ev = (...a) => a.filter(Boolean).map((x) => safeText(x, 200));

  if (spf) {
    const r = spf.result;
    if (r === 'fail') indicators.push({ id: 'auth.spf-fail', confidence: 1, evidence: ev(`SPF = GAGAL untuk domain amplop "${spf.domain || 'tidak diketahui'}" (sumber: ${spf.source})`) });
    else if (r === 'softfail') indicators.push({ id: 'auth.spf-softfail', confidence: 1, evidence: ev(`SPF = GAGAL RINGAN (softfail) untuk domain amplop "${spf.domain || 'tidak diketahui'}"`) });
    else if (['none', 'neutral', 'permerror', 'temperror'].includes(r)) indicators.push({ id: 'auth.spf-none', confidence: r === 'none' ? 1 : 0.6, evidence: ev(`SPF = ${r.toUpperCase()}`) });
  }
  if (dkim.length) {
    const failing = dkim.filter((d) => d.result === 'fail');
    if (failing.length && !dkimAligned) {
      indicators.push({
        id: 'auth.dkim-fail', confidence: dkimPassing.length ? 0.6 : 1,
        evidence: ev(...failing.map((d) => `DKIM = GAGAL untuk domain penandatangan "${d.domain || 'tidak diketahui'}"`)),
      });
    } else if (!dkimPassing.length && failing.length === 0 && dkim.every((d) => d.result === 'none')) {
      indicators.push({ id: 'auth.dkim-missing', confidence: 1, evidence: ev('Tidak ada tanda tangan DKIM (dkim=none)') });
    }
  } else if (hasAuthData && !dkimPassing.length) {
    indicators.push({ id: 'auth.dkim-missing', confidence: 0.8, evidence: ev(sigDomains.length ? `DKIM-Signature ada (d=${sigDomains[0]}), tetapi server penerima tidak mencatat hasil DKIM` : 'Server penerima tidak mencatat hasil DKIM') });
  }
  if (dmarc) {
    if (dmarc.result === 'fail') {
      indicators.push({
        id: 'auth.dmarc-fail', confidence: 1,
        evidence: ev(`DMARC = GAGAL untuk domain pengirim "${dmarc.headerFrom || fromDomain}"${dmarc.policy ? ` (kebijakan domain: p=${dmarc.policy})` : ''}`),
      });
    } else if (['none', 'bestguesspass'].includes(dmarc.result)) {
      indicators.push({ id: 'auth.dmarc-missing', confidence: 1, evidence: ev(`DMARC = ${dmarc.result.toUpperCase()}`) });
    }
  } else if (hasAuthData) {
    indicators.push({ id: 'auth.dmarc-missing', confidence: 0.7, evidence: ev('Server penerima tidak mencatat hasil DMARC') });
  }
  if (hasAuthData && fromDomain && alignment.anyPassing && !alignment.aligned && dmarc?.result !== 'pass') {
    const parts = [];
    if (spfPass) parts.push(`SPF lulus untuk "${spf.domain || 'tidak diketahui'}"`);
    if (dkimPassing.length) parts.push(`DKIM lulus untuk "${dkimPassing.map((d) => d.domain).filter(Boolean).join(', ') || 'tidak diketahui'}"`);
    indicators.push({
      id: 'auth.alignment-failure', confidence: dmarc?.result === 'fail' ? 1 : 0.75,
      evidence: ev(`${parts.join(' dan ')}, tetapi domain pengirim yang terlihat adalah "${fromDomain}"`),
    });
  }
  if (arc && arc.result === 'fail') {
    indicators.push({ id: 'auth.arc-fail', confidence: 1, evidence: ev('Validasi rantai ARC = GAGAL') });
  }
  if (received?.anomalies?.length) {
    indicators.push({ id: 'header.received-anomaly', confidence: Math.min(1, 0.5 + 0.25 * received.anomalies.length), evidence: ev(...received.anomalies.slice(0, 3)) });
  }

  const notes = [];
  if (!hasAuthData) notes.push('Header Authentication-Results, Received-SPF, dan ARC tidak ditemukan, sehingga SPF/DKIM/DMARC tidak dapat diperiksa.');
  if (multiAuthserv) notes.push('Ada beberapa header Authentication-Results dari server berbeda; hanya yang paling atas (ditambahkan terakhir oleh server penerima) yang dipercaya.');
  if (hasAuthData) notes.push('MailGuard membaca hasil yang dicatat server penerima; MailGuard tidak memverifikasi ulang tanda tangan dan tidak melakukan pengecekan DNS.');
  if (alignment.anyPassing) notes.push('Hasil LULUS hanya membuktikan ada domain yang lolos autentikasi; penyerang bisa lolos SPF/DKIM dengan domain milik mereka. Yang penting adalah keselarasan dengan domain pengirim yang terlihat.');

  const ips = received?.originIp ? [received.originIp] : [];

  return {
    available: true,
    from, replyTo, returnPath,
    authentication: {
      available: hasAuthData,
      authservId: primary?.authservId || null,
      spf: spf ? { ...spf, explanation: RESULT_EXPLANATIONS.spf[spf.result] || '' } : null,
      dkim: dkim.map((d) => ({ ...d, explanation: RESULT_EXPLANATIONS.dkim[d.result] || '' })),
      dmarc: dmarc ? { ...dmarc, explanation: RESULT_EXPLANATIONS.dmarc[dmarc.result] || '' } : null,
      arc: arc ? { ...arc, explanation: RESULT_EXPLANATIONS.arc[arc.result] || '' } : null,
      alignment,
      notes,
    },
    received,
    indicators,
    entities: { ips },
  };
}
