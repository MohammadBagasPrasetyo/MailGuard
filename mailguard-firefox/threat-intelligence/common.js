/**
 * Shared helpers for threat-intelligence providers.
 *
 * Privacy rules enforced here:
 *  - requests are sent WITHOUT cookies (credentials: 'omit') and without referrer;
 *  - only URLs / domains / IPs are ever shared - never subject, sender, body;
 *  - URLs are reduced before sharing (see prepareUrlForSharing): user-info and
 *    fragments are always removed, query strings are removed by default, and
 *    URLs on capability-link hosts (Google Docs, Dropbox, OneDrive...) are
 *    reduced to their origin because their path IS the secret.
 */

export class TiError extends Error {
  /** @param {'auth'|'rate-limit'|'network'|'timeout'|'bad-response'|'permission'|'locked'} kind */
  constructor(kind, message, status = 0) {
    super(message);
    this.name = 'TiError';
    this.kind = kind;
    this.status = status;
  }
}

const MAX_BODY_CHARS = 1_000_000;

export async function tiFetch(url, { method = 'GET', headers = {}, body, timeoutMs = 8000, signal } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new DOMException('timeout', 'TimeoutError')), timeoutMs);
  if (signal) {
    if (signal.aborted) ctrl.abort(signal.reason);
    else signal.addEventListener('abort', () => ctrl.abort(signal.reason), { once: true });
  }
  let resp;
  try {
    resp = await fetch(url, {
      method, headers, body,
      credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', redirect: 'follow',
      signal: ctrl.signal,
    });
  } catch (err) {
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') throw new TiError('timeout', 'Layanan tidak menjawab tepat waktu.');
    throw new TiError('network', 'Permintaan jaringan gagal (offline, diblokir, atau izin belum diberikan).');
  } finally {
    clearTimeout(timer);
  }
  if (resp.status === 401 || resp.status === 403) throw new TiError('auth', 'Layanan menolak kunci API atau akses Anda.', resp.status);
  if (resp.status === 429 || resp.status === 509) throw new TiError('rate-limit', 'Terlalu banyak permintaan ke layanan ini, coba lagi nanti.', resp.status);
  return resp;
}

export async function readJson(resp) {
  const text = (await resp.text()).slice(0, MAX_BODY_CHARS);
  try {
    return JSON.parse(text);
  } catch {
    throw new TiError('bad-response', 'Layanan mengirim balasan yang tidak terduga.', resp.status);
  }
}

export async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** base64url without padding (VirusTotal URL identifier). UTF-8 safe. */
export function base64UrlNoPad(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64Std(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** Simple sliding-window limiter. tryAcquire() never waits. */
export class RateLimiter {
  constructor(max, windowMs) {
    this.max = max;
    this.windowMs = windowMs;
    this.stamps = [];
  }

  tryAcquire(now = Date.now()) {
    this.stamps = this.stamps.filter((t) => now - t < this.windowMs);
    if (this.stamps.length >= this.max) return false;
    this.stamps.push(now);
    return true;
  }
}

/* ------------------------------ URL sharing policy ------------------------------ */

/** Hosts whose URL path/query is itself a secret (capability links). */
const CAPABILITY_HOST_SUFFIXES = [
  'docs.google.com', 'drive.google.com', 'forms.gle', 'calendar.google.com', 'meet.google.com',
  'dropbox.com', 'onedrive.live.com', '1drv.ms', 'sharepoint.com', 'notion.site', 'notion.so', 'wetransfer.com',
  'we.tl', 'box.com', 'zoom.us', 'teams.microsoft.com', 'slack.com', 'figma.com', 'airtable.com', 'canva.com',
];

/** Hosts that must never be sent anywhere (they identify the user's own mailbox). */
const NEVER_SHARE_HOSTS = ['mail.google.com', 'accounts.google.com', 'myaccount.google.com', 'outlook.live.com', 'outlook.office.com'];

const INTERNAL_TLDS = /\.(?:local|internal|lan|corp|home|intranet|localdomain|test|invalid|example)$/;

function hostMatches(host, list) {
  return list.some((s) => host === s || host.endsWith('.' + s));
}

function isPrivateHost(host) {
  if (!host.includes('.') && !host.includes(':')) return true;
  if (INTERNAL_TLDS.test(host)) return true;
  const m = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  return host === '::1' || host.startsWith('fe80') || host.startsWith('fc') || host.startsWith('fd');
}

/**
 * Reduce a URL before sharing it with an external service.
 * @param {string} href
 * @param {'domain-only'|'strip-query'|'full'} mode
 * @returns {{url:string, reduced:boolean}|null} null = never share this URL
 */
export function prepareUrlForSharing(href, mode = 'strip-query') {
  let u;
  try { u = new URL(href); } catch { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  const host = u.hostname.toLowerCase();
  if (isPrivateHost(host) || hostMatches(host, NEVER_SHARE_HOSTS)) return null;

  const origin = `${u.protocol}//${u.host}/`;
  if (mode === 'domain-only' || hostMatches(host, CAPABILITY_HOST_SUFFIXES)) {
    return { url: origin, reduced: u.pathname !== '/' || !!u.search || !!u.hash || !!u.username };
  }
  const base = `${u.protocol}//${u.host}${u.pathname}`;
  if (mode === 'full') {
    return { url: base + u.search, reduced: !!u.hash || !!u.username };
  }
  return { url: base, reduced: !!u.search || !!u.hash || !!u.username };
}

/** Domains that are not worth an external lookup (huge, well-known or infrastructure). */
export function isWellKnownDomain(reg, knownSet) {
  return knownSet.has(reg);
}
