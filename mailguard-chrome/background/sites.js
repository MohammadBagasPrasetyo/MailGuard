/**
 * Supported webmail sites.
 *
 * KNOWN_MAIL_MATCHES are baked into the manifest (content_scripts.matches and
 * host_permissions) - a test keeps the two lists identical.
 * Any other webmail (company Roundcube / Zimbra / on-prem OWA ...) is opt-in
 * per site: the user grants that ONE origin from the popup, then the content
 * scripts are registered for it. MailGuard never asks for "all websites" to
 * read mail.
 */

export const KNOWN_MAIL_MATCHES = Object.freeze([
  'https://mail.google.com/*',
  'https://outlook.office.com/*',
  'https://outlook.office365.com/*',
  'https://outlook.live.com/*',
  'https://outlook.cloud.microsoft/*',
  'https://mail.yahoo.com/*',
  'https://mail.zoho.com/*',
  'https://mail.zoho.eu/*',
  'https://mail.zoho.in/*',
  'https://mail.zoho.com.au/*',
  'https://mail.zoho.jp/*',
]);

const KNOWN_HOSTS = new Set(KNOWN_MAIL_MATCHES.map((m) => m.slice('https://'.length, -2)));

export const MAX_CUSTOM_SITES = 50;

/** "https://host[:port]" for an https URL, else null. Rejects extension/internal schemes and credentials. */
export function normalizeOrigin(input) {
  let u;
  try { u = new URL(String(input || '')); } catch { return null; }
  if (u.protocol !== 'https:' || !u.hostname || u.username || u.password) return null;
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(u.hostname) && !/^\[[0-9a-f:]+\]$/i.test(u.hostname)) return null;
  return u.origin;
}

export const originPattern = (origin) => `${origin}/*`;

export function isKnownMailUrl(url) {
  const o = normalizeOrigin(url);
  return !!o && KNOWN_HOSTS.has(new URL(o).host);
}

export function isCustomMailUrl(url, customSites) {
  const o = normalizeOrigin(url);
  return !!o && Array.isArray(customSites) && customSites.includes(o);
}

/** Registered-script id for an origin (stable, ASCII). */
export function scriptId(origin) {
  let h = 0x811c9dc5;
  for (let i = 0; i < origin.length; i++) { h ^= origin.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return `mg-site-${h.toString(16).padStart(8, '0')}`;
}

/** Keep only well-formed, de-duplicated, non-built-in https origins. */
export function cleanCustomSites(list) {
  const out = [];
  for (const x of Array.isArray(list) ? list : []) {
    const o = normalizeOrigin(x);
    if (!o || isKnownMailUrl(o) || out.includes(o)) continue;
    out.push(o);
    if (out.length >= MAX_CUSTOM_SITES) break;
  }
  return out;
}
