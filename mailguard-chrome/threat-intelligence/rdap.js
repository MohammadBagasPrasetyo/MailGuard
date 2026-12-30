/**
 * Domain age via RDAP (public registration data, no API key).
 * GET https://rdap.org/domain/{domain}  - the bootstrap service redirects to
 * the authoritative registry RDAP server. The "registration" event date gives
 * the creation time. Only the domain name is sent.
 */

import { tiFetch, readJson, TiError } from './common.js';

export const id = 'rdap';
export const label = 'Usia domain (RDAP)';
export const origins = ['https://rdap.org/*'];
export const needsKey = false;

/**
 * @param {{domains:string[]}} p
 * @returns {Promise<Map<string, {ageDays?:number, created?:string, unknown?:boolean}>>}
 */
export async function check({ domains, signal, now = Date.now() }) {
  const result = new Map();
  for (const domain of domains.slice(0, 4)) {
    let resp;
    try {
      resp = await tiFetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { Accept: 'application/rdap+json, application/json' }, signal, timeoutMs: 6000 });
    } catch (err) {
      if (err instanceof TiError && ['network', 'timeout'].includes(err.kind)) { result.set(domain, { unknown: true }); continue; }
      throw err;
    }
    if (resp.status === 404 || resp.status === 400) { result.set(domain, { unknown: true }); continue; }
    if (!resp.ok) { result.set(domain, { unknown: true }); continue; }
    const json = await readJson(resp);
    const reg = (json.events || []).find((e) => String(e.eventAction).toLowerCase() === 'registration');
    const t = reg?.eventDate ? Date.parse(reg.eventDate) : NaN;
    if (!Number.isFinite(t)) { result.set(domain, { unknown: true }); continue; }
    result.set(domain, { ageDays: Math.max(0, Math.floor((now - t) / 86400000)), created: new Date(t).toISOString() });
  }
  return result;
}
