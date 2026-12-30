/**
 * VirusTotal API v3 - URL report lookup.
 * GET https://www.virustotal.com/api/v3/urls/{id}   header: x-apikey
 * {id} = URL-safe base64 of the URL without padding.
 *
 * MailGuard only LOOKS UP existing reports. It never submits URLs for
 * scanning, because submissions are shared with the VirusTotal community.
 * The free public quota is 4 requests/minute, so lookups are limited and a
 * 429 is reported as "rate-limited" instead of failing the analysis.
 */

import { tiFetch, readJson, TiError, base64UrlNoPad, RateLimiter } from './common.js';

export const id = 'virusTotal';
export const label = 'VirusTotal';
export const origins = ['https://www.virustotal.com/*'];
export const needsKey = true;

const limiter = new RateLimiter(4, 60_000);
export const MAX_PER_SCAN = 4;

/**
 * @returns {Promise<Map<string, {malicious:number, suspicious:number, harmless:number, undetected:number, total:number, notFound?:boolean, lastAnalysis?:number}>>}
 */
/**
 * File report lookup by SHA-256. Only the hash is sent, never the file.
 * @returns {Promise<Map<string, {malicious:number, suspicious:number, harmless:number, undetected:number, total:number, notFound?:boolean}>>}
 */
export async function checkFiles({ hashes, apiKey, signal }) {
  const result = new Map();
  let rateLimited = false;
  for (const sha of hashes.slice(0, MAX_PER_SCAN)) {
    if (!/^[0-9a-f]{64}$/.test(sha)) continue;
    if (!limiter.tryAcquire()) { rateLimited = true; break; }
    const resp = await tiFetch(`https://www.virustotal.com/api/v3/files/${sha}`, {
      headers: { 'x-apikey': apiKey, Accept: 'application/json' }, signal,
    });
    if (resp.status === 404) { result.set(sha, { notFound: true, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total: 0 }); continue; }
    if (resp.status === 401 || resp.status === 403) throw new TiError('auth', 'VirusTotal menolak kunci API.', resp.status);
    if (!resp.ok) throw new TiError('bad-response', `VirusTotal membalas dengan HTTP ${resp.status}.`, resp.status);
    const json = await readJson(resp);
    const s = json?.data?.attributes?.last_analysis_stats || {};
    const n = (k) => Number(s[k]) || 0;
    result.set(sha, {
      malicious: n('malicious'), suspicious: n('suspicious'), harmless: n('harmless'), undetected: n('undetected'),
      total: n('malicious') + n('suspicious') + n('harmless') + n('undetected') + n('timeout'),
      lastAnalysis: Number(json?.data?.attributes?.last_analysis_date) || undefined,
    });
  }
  if (rateLimited && result.size === 0) throw new TiError('rate-limit', 'Kuota gratis VirusTotal (4 permintaan/menit) sedang habis.');
  return result;
}

export async function check({ targets, apiKey, signal }) {
  const result = new Map();
  let rateLimited = false;
  for (const t of targets.slice(0, MAX_PER_SCAN)) {
    if (!limiter.tryAcquire()) { rateLimited = true; break; }
    const resp = await tiFetch(`https://www.virustotal.com/api/v3/urls/${base64UrlNoPad(t.sent)}`, {
      headers: { 'x-apikey': apiKey, Accept: 'application/json' }, signal,
    });
    if (resp.status === 404) { result.set(t.href, { notFound: true, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total: 0 }); continue; }
    if (!resp.ok) throw new TiError('bad-response', `VirusTotal membalas dengan HTTP ${resp.status}.`, resp.status);
    const json = await readJson(resp);
    const attrs = json?.data?.attributes || {};
    const s = attrs.last_analysis_stats || {};
    const malicious = Number(s.malicious) || 0;
    const suspicious = Number(s.suspicious) || 0;
    const harmless = Number(s.harmless) || 0;
    const undetected = Number(s.undetected) || 0;
    result.set(t.href, {
      malicious, suspicious, harmless, undetected,
      total: malicious + suspicious + harmless + undetected + (Number(s.timeout) || 0),
      lastAnalysis: Number(attrs.last_analysis_date) || undefined,
      // Where VirusTotal's own crawler ended up (may be absent). Used for redirect inspection.
      finalUrl: typeof attrs.last_final_url === 'string' && /^https?:\/\//i.test(attrs.last_final_url) ? attrs.last_final_url.slice(0, 500) : undefined,
      chain: Array.isArray(attrs.redirection_chain) ? attrs.redirection_chain.filter((x) => typeof x === 'string' && /^https?:\/\//i.test(x)).slice(0, 8).map((x) => x.slice(0, 300)) : undefined,
    });
  }
  if (rateLimited && result.size === 0) throw new TiError('rate-limit', 'Kuota gratis VirusTotal (4 permintaan/menit) sedang habis.');
  return result;
}
