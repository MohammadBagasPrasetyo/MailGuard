/**
 * Static (offline) redirect unwrapping. Finds destinations that are embedded
 * inside a URL (query parameters, path segments, fragment), including values
 * that are percent-encoded several times or base64/base64url encoded, and
 * follows them up to MAX_HOPS levels. No network access, nothing is fetched.
 *
 * Returns the hops in order: [{ href, via }]. `via` says where it was found:
 * "param:<name>", "base64:<name>", "path", "fragment".
 */
import { REDIRECT_PARAMS } from './data/lists.js';

export const MAX_HOPS = 4;
const URL_RE = /^(?:https?:)?\/\/[^\s/]+/i;

function decodeRepeated(v, rounds = 3) {
  let s = String(v);
  for (let i = 0; i < rounds; i++) {
    if (!/%[0-9a-f]{2}/i.test(s)) break;
    try { const d = decodeURIComponent(s); if (d === s) break; s = d; } catch { break; }
  }
  return s;
}

function fromBase64(v) {
  const s = String(v).trim();
  if (s.length < 12 || s.length > 2000 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(s)) return null;
  try {
    const b = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b + '='.repeat((4 - (b.length % 4)) % 4));
    if (/[^\x20-\x7e]/.test(bin)) return null;
    return /^https?:\/\//i.test(bin) ? bin : null;
  } catch { return null; }
}

function normalizeTarget(t) {
  const s = t.startsWith('//') ? `https:${t}` : t;
  try {
    const u = new URL(s);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
  } catch { return null; }
}

/** Direct embedded destinations of ONE url (no recursion). */
export function embeddedTargets(href) {
  let u;
  try { u = new URL(href); } catch { return []; }
  const out = [];
  for (const [k, v] of u.searchParams) {
    const key = k.toLowerCase();
    const val = decodeRepeated(v);
    if (URL_RE.test(val) && (REDIRECT_PARAMS.has(key) || /^https?:\/\//i.test(val))) { out.push({ raw: val, via: `param:${key}` }); continue; }
    const b = fromBase64(val);
    if (b) out.push({ raw: b, via: `base64:${key}` });
  }
  const pm = (u.pathname + u.search).match(/\/(https?:\/\/[^\s?#]+|https?%3a%2f%2f[^\s?#]+)/i);
  if (pm) out.push({ raw: decodeRepeated(pm[1]), via: 'path' });
  if (u.hash.length > 8) {
    const fv = decodeRepeated(u.hash.slice(1).replace(/^[^=]*=(?=https?)/i, ''));
    if (/^https?:\/\//i.test(fv)) out.push({ raw: fv, via: 'fragment' });
  }
  const res = [];
  for (const o of out) {
    const n = normalizeTarget(o.raw);
    if (n && n !== u.href) res.push({ href: n, via: o.via });
  }
  return res;
}

/** Follow the first embedded destination repeatedly (loop-safe). */
export function unwrapRedirects(href, maxHops = MAX_HOPS) {
  const hops = [];
  const seen = new Set([String(href).toLowerCase()]);
  let cur = href;
  while (hops.length < maxHops) {
    const next = embeddedTargets(cur).find((t) => !seen.has(t.href.toLowerCase()));
    if (!next) break;
    seen.add(next.href.toLowerCase());
    hops.push(next);
    cur = next.href;
  }
  return hops;
}
