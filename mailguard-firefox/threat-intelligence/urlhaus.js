/**
 * abuse.ch URLhaus - malware URL database.
 *
 * abuse.ch requires an Auth-Key (free, created at https://auth.abuse.ch/) for
 * API access since 2025. The key is sent in the "Auth-Key" header.
 * Endpoints (form-encoded POST):
 *   /v1/url/   url=<url>     exact URL lookup
 *   /v1/host/  host=<host>   host lookup (used in "domain-only" privacy mode)
 *
 * Response: query_status = "ok" | "no_results" | "invalid_url" | ...,
 *           url_status = "online" | "offline" | "unknown", threat, tags.
 */

import { tiFetch, readJson, TiError } from './common.js';

export const id = 'urlhaus';
export const label = 'URLhaus (abuse.ch)';
export const origins = ['https://urlhaus-api.abuse.ch/*'];
export const needsKey = true;

const BASE = 'https://urlhaus-api.abuse.ch/v1';

async function post(path, field, value, apiKey, signal) {
  const resp = await tiFetch(`${BASE}/${path}/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Auth-Key': apiKey, Accept: 'application/json' },
    body: new URLSearchParams({ [field]: value }).toString(),
    signal,
  });
  if (!resp.ok) throw new TiError('bad-response', `URLhaus membalas dengan HTTP ${resp.status}.`, resp.status);
  return readJson(resp);
}

/**
 * @param {{targets:{href:string, sent:string, host:string}[], apiKey:string, domainOnly?:boolean}} p
 * @returns {Promise<Map<string, {listed:boolean, status?:string, threat?:string, tags?:string[]}>>}
 */
export async function check({ targets, apiKey, domainOnly = false, signal }) {
  const result = new Map();
  for (const t of targets) {
    const json = domainOnly ? await post('host', 'host', t.host, apiKey, signal) : await post('url', 'url', t.sent, apiKey, signal);
    const qs = String(json.query_status || '');
    if (qs === 'ok') {
      if (domainOnly) {
        const online = Number(json.urls_online) || 0;
        result.set(t.href, { listed: true, status: online > 0 ? 'online' : 'offline', threat: 'penyebaran malware (host)' });
      } else {
        result.set(t.href, {
          listed: true,
          status: String(json.url_status || 'unknown'),
          threat: String(json.threat || 'malware_download').replace(/_/g, ' '),
          tags: Array.isArray(json.tags) ? json.tags.slice(0, 5).map(String) : [],
        });
      }
    } else if (qs === 'no_results' || qs === 'invalid_url' || qs === 'invalid_host') {
      result.set(t.href, { listed: false });
    } else if (/auth|unauthori[sz]ed/i.test(qs)) {
      throw new TiError('auth', 'URLhaus menolak Auth-Key.', 401);
    } else {
      throw new TiError('bad-response', `Status kueri URLhaus: ${qs.slice(0, 40)}`);
    }
  }
  return result;
}
