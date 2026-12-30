/**
 * AbuseIPDB - IP reputation. Relevant only when an IP address is part of the
 * delivery path (originating Received hop) or when a link points at a raw IP.
 * GET https://api.abuseipdb.com/api/v2/check?ipAddress=...&maxAgeInDays=90
 * headers: Key, Accept: application/json
 *
 * Only public IP addresses are ever sent; private ranges are filtered out.
 */

import { tiFetch, readJson, TiError } from './common.js';

export const id = 'abuseipdb';
export const label = 'AbuseIPDB';
export const origins = ['https://api.abuseipdb.com/*'];
export const needsKey = true;

/**
 * @param {{ips:string[], apiKey:string}} p
 * @returns {Promise<Map<string, {abuseScore:number, reports:number, country?:string, isp?:string}>>}
 */
export async function check({ ips, apiKey, signal }) {
  const result = new Map();
  for (const ip of ips.slice(0, 3)) {
    const resp = await tiFetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, {
      headers: { Key: apiKey, Accept: 'application/json' }, signal,
    });
    if (resp.status === 422) { result.set(ip, { abuseScore: 0, reports: 0 }); continue; }
    if (!resp.ok) throw new TiError('bad-response', `AbuseIPDB membalas dengan HTTP ${resp.status}.`, resp.status);
    const d = (await readJson(resp))?.data;
    if (!d) throw new TiError('bad-response', 'AbuseIPDB mengirim balasan yang tidak terduga.');
    result.set(ip, {
      abuseScore: Number(d.abuseConfidenceScore) || 0,
      reports: Number(d.totalReports) || 0,
      country: d.countryCode ? String(d.countryCode).slice(0, 3) : undefined,
      isp: d.isp ? String(d.isp).slice(0, 80) : undefined,
    });
  }
  return result;
}
