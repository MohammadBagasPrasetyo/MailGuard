/**
 * Converts normalised threat-intelligence results (see
 * threat-intelligence/index.js) into risk indicators. Pure function: no
 * network access here, so the detection engine stays offline-capable.
 *
 * Absence of a listing is NEVER treated as evidence of safety.
 */

import { safeText, defangUrl } from './sanitize.js';

/**
 * @param {object|null} intel
 *   {
 *     urls:   { [href]: { safeBrowsing?, virusTotal?, urlhaus?, phishtank? } },
 *     domains:{ [domain]: { ageDays, created, source } },
 *     ips:    { [ip]: { abuseScore, reports, country, isp } },
 *   }
 */
export function analyzeIntel(intel) {
  const indicators = [];
  if (!intel) return { indicators, summary: null };

  const confirmed = [];
  const flagged = [];
  for (const [href, r] of Object.entries(intel.urls || {})) {
    const shown = defangUrl(href, 90);
    if (r.safeBrowsing?.matched) {
      confirmed.push(`${shown} — Google Safe Browsing: ${safeText((r.safeBrowsing.threats || []).join(', ') || 'cocok dengan daftar ancaman', 80)}`);
    }
    if (r.urlhaus?.listed) {
      const online = r.urlhaus.status === 'online';
      (online ? confirmed : flagged).push(`${shown} — URLhaus: ${safeText(r.urlhaus.threat || 'penyebaran malware', 60)} (${safeText(r.urlhaus.status || 'tidak diketahui', 20)})`);
    }
    if (r.phishtank?.listed) {
      (r.phishtank.verified && r.phishtank.valid ? confirmed : flagged).push(`${shown} — PhishTank: ${r.phishtank.verified ? 'phishing terverifikasi' : 'dilaporkan, belum terverifikasi'}`);
    }
    if (r.virusTotal) {
      const { malicious = 0, suspicious = 0 } = r.virusTotal;
      if (malicious >= 3) flagged.push(`${shown} — VirusTotal: ${malicious} mesin pemindai menandainya berbahaya`);
      else if (malicious + suspicious > 0) flagged.push(`${shown} — VirusTotal: ${malicious} berbahaya / ${suspicious} mencurigakan (jumlah mesin sedikit)`);
    }
  }
  if (confirmed.length) indicators.push({ id: 'intel.malicious-url-confirmed', confidence: 1, evidence: confirmed.slice(0, 5) });
  if (flagged.length) {
    const strong = flagged.some((e) => /VirusTotal: \d+ mesin/.test(e) || /URLhaus/.test(e) || /terverifikasi/.test(e));
    indicators.push({ id: 'intel.malicious-url-flagged', confidence: strong ? 0.9 : 0.55, evidence: flagged.slice(0, 5) });
  }

  for (const [sha, r] of Object.entries(intel.files || {})) {
    const { malicious = 0, suspicious = 0, notFound } = r || {};
    if (notFound) continue; // unknown file: absence is not evidence of safety
    const ev = `SHA-256 ${sha.slice(0, 16)}… — VirusTotal: ${malicious} berbahaya / ${suspicious} mencurigakan (jumlah mesin)`;
    if (malicious >= 5) indicators.push({ id: 'intel.file-hash-malicious', confidence: 1, evidence: [ev] });
    else if (malicious >= 1 || suspicious >= 2) indicators.push({ id: 'intel.file-hash-suspicious', confidence: malicious >= 3 ? 0.9 : 0.6, evidence: [ev] });
  }

  const newest = Object.entries(intel.domains || {})
    .filter(([, d]) => Number.isFinite(d?.ageDays))
    .sort((a, b) => a[1].ageDays - b[1].ageDays);
  if (newest.length) {
    const [domain, d] = newest[0];
    const ev = `${safeText(domain, 80)} baru didaftarkan ${d.ageDays} hari lalu${d.created ? ` (${safeText(d.created.slice(0, 10), 12)})` : ''}`;
    if (d.ageDays < 30) indicators.push({ id: 'intel.domain-new', confidence: d.ageDays < 7 ? 1 : 0.85, evidence: [ev] });
    else if (d.ageDays < 90) indicators.push({ id: 'intel.domain-young', confidence: 0.8, evidence: [ev] });
  }

  for (const [ip, r] of Object.entries(intel.ips || {})) {
    if (!Number.isFinite(r?.abuseScore)) continue;
    const ev = `${ip}: tingkat keyakinan AbuseIPDB ${r.abuseScore}% (${r.reports ?? 0} laporan${r.country ? `, ${safeText(r.country, 4)}` : ''})`;
    if (r.abuseScore >= 50) indicators.push({ id: 'intel.ip-abuse-high', confidence: 1, evidence: [ev] });
    else if (r.abuseScore >= 25) indicators.push({ id: 'intel.ip-abuse-medium', confidence: 0.8, evidence: [ev] });
  }

  return { indicators, summary: { confirmed: confirmed.length, flagged: flagged.length } };
}
