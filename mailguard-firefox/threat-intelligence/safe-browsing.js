/**
 * Google Safe Browsing - Lookup API v4 (threatMatches:find).
 * Docs: https://developers.google.com/safe-browsing/v4/lookup-api
 *
 * Sends only the (already reduced) URLs. The API key is passed in the query
 * string as required by the API and is read from the encrypted vault at call
 * time - never from source code.
 */

import { tiFetch, readJson, TiError } from './common.js';

export const id = 'safeBrowsing';
export const label = 'Google Safe Browsing';
export const origins = ['https://safebrowsing.googleapis.com/*'];
export const needsKey = true;

const ENDPOINT = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';

/**
 * @param {{targets:{href:string, sent:string}[], apiKey:string, appVersion:string, signal?:AbortSignal}} p
 * @returns {Promise<Map<string, {matched:boolean, threats:string[]}>>} keyed by original href
 */
export async function check({ targets, apiKey, appVersion = '1.0.0', signal }) {
  const result = new Map();
  if (!targets.length) return result;
  const body = {
    client: { clientId: 'mailguard-extension', clientVersion: appVersion },
    threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'],
      threatEntryTypes: ['URL'],
      threatEntries: targets.slice(0, 500).map((t) => ({ url: t.sent })),
    },
  };
  const resp = await tiFetch(`${ENDPOINT}?key=${encodeURIComponent(apiKey)}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal,
  });
  if (resp.status === 400) throw new TiError('auth', 'Safe Browsing menolak permintaan (periksa kunci API).', 400);
  if (!resp.ok) throw new TiError('bad-response', `Safe Browsing membalas dengan HTTP ${resp.status}.`, resp.status);
  const json = await readJson(resp);
  const bySent = new Map();
  for (const m of json.matches || []) {
    const key = m?.threat?.url;
    if (!key) continue;
    if (!bySent.has(key)) bySent.set(key, new Set());
    bySent.get(key).add(String(m.threatType || 'THREAT').toLowerCase().replace(/_/g, ' '));
  }
  for (const t of targets) {
    const threats = [...(bySent.get(t.sent) || [])];
    result.set(t.href, { matched: threats.length > 0, threats });
  }
  return result;
}
