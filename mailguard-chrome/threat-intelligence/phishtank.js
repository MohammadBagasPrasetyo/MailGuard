/**
 * PhishTank - community phishing URL database.
 * POST https://checkurl.phishtank.com/checkurl/  (form: url, format=json, app_key)
 *
 * The application key is OPTIONAL (unauthenticated requests are heavily
 * rate-limited and may return HTTP 509). PhishTank has restricted new
 * application-key registration in the past, so this provider is best treated
 * as a bonus source.
 *
 * Response: results.in_database, results.verified, results.valid,
 *           results.phish_id, results.phish_detail_page
 */

import { tiFetch, readJson, TiError, base64Std } from './common.js';

export const id = 'phishtank';
export const label = 'PhishTank';
export const origins = ['https://checkurl.phishtank.com/*'];
export const needsKey = false;

const yes = (v) => v === true || v === 'y' || v === 'yes' || v === 'true' || v === 1;

/**
 * @returns {Promise<Map<string, {listed:boolean, verified?:boolean, valid?:boolean}>>}
 */
export async function check({ targets, apiKey, signal }) {
  const result = new Map();
  for (const t of targets) {
    const form = new URLSearchParams({ url: base64Std(t.sent), format: 'json' });
    if (apiKey) form.set('app_key', apiKey);
    const resp = await tiFetch('https://checkurl.phishtank.com/checkurl/', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: form.toString(), signal,
    });
    if (!resp.ok) throw new TiError('bad-response', `PhishTank membalas dengan HTTP ${resp.status}.`, resp.status);
    const json = await readJson(resp);
    const r = json?.results;
    if (!r) throw new TiError('bad-response', 'PhishTank mengirim balasan yang tidak terduga.');
    const listed = yes(r.in_database);
    result.set(t.href, listed ? { listed: true, verified: yes(r.verified), valid: yes(r.valid) } : { listed: false });
  }
  return result;
}
