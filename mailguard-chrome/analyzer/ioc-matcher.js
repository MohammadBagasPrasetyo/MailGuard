/**
 * IOC matcher - pure functions, no storage / network / DOM.
 *
 * Builds an in-memory index from imported threat lists (domains, URLs, IPs and
 * file hashes) and answers "is this indicator listed, and in which list?".
 * The engine receives the index through ctx.ioc, so it stays testable and
 * independent from where lists are stored.
 */

import { normalizeHost, isIPAddress, isIPv4, parseUrlSafe, MULTI_PART_SUFFIXES } from './domain-utils.js';

/**
 * Canonical key for a URL: host[:port] + path + query, scheme-agnostic
 * (feeds list http and https variants interchangeably), fragment dropped,
 * trailing slash dropped except for the bare root.
 * @returns {{key:string, host:string, path:string, search:string, root:boolean}|null}
 */
export function urlKey(href) {
  const u = parseUrlSafe(String(href ?? ''));
  if (!u || !u.hostname || !/^(?:https?|ftp):$/.test(u.protocol)) return null;
  const host = u.host.toLowerCase();
  let path = u.pathname || '/';
  if (path.length > 1 && path.endsWith('/')) path = path.replace(/\/+$/, '') || '/';
  const search = u.search || '';
  return { key: host + path + search, host, path, search, root: path === '/' && !search };
}

/**
 * @param {{id?:string, name?:string, enabled?:boolean, domains?:string[], urls?:string[], ips?:string[], sha256?:string[], sha1?:string[]}[]} lists
 */
export function createIocIndex(lists = []) {
  const domains = new Map();
  const urls = new Map();
  const ips = new Map();
  const sha256 = new Map();
  const sha1 = new Map();
  let listCount = 0;

  for (const l of lists || []) {
    if (!l || l.enabled === false) continue;
    listCount++;
    const name = String(l.name || 'daftar impor').slice(0, 80);
    const fill = (map, arr) => { for (const v of arr || []) if (typeof v === 'string' && !map.has(v)) map.set(v, name); };
    fill(domains, l.domains);
    fill(urls, l.urls);
    fill(ips, l.ips);
    fill(sha256, l.sha256);
    fill(sha1, l.sha1);
  }

  const size = domains.size + urls.size + ips.size + sha256.size + sha1.size;

  return {
    size,
    stats: { lists: listCount, domains: domains.size, urls: urls.size, ips: ips.size, sha256: sha256.size, sha1: sha1.size },

    /** A listed domain also covers its subdomains. */
    matchDomain(hostInput) {
      const host = normalizeHost(hostInput);
      if (!host || isIPAddress(host) || !domains.size) return null;
      const labels = host.split('.');
      for (let i = 0; i <= labels.length - 2; i++) {
        const cand = labels.slice(i).join('.');
        if (MULTI_PART_SUFFIXES.has(cand)) continue;
        const list = domains.get(cand);
        if (list) return { type: 'domain', list, entry: cand };
      }
      return null;
    },

    /** Exact URL, or a listed URL path that is a parent of this one (boundary-aware). */
    matchUrl(href) {
      if (!urls.size) return null;
      const k = urlKey(href);
      if (!k) return null;
      const exact = urls.get(k.key);
      if (exact) return { type: 'url', list: exact, entry: k.key };
      if (k.search) {
        const noQuery = urls.get(k.host + k.path);
        if (noQuery) return { type: 'url', list: noQuery, entry: k.host + k.path };
      }
      let p = k.path;
      while (p.length > 1 && p.includes('/')) {
        p = p.slice(0, p.lastIndexOf('/'));
        if (p.length > 1 || p === '') {
          if (p === '') break; // bare root is never a prefix match
          const hit = urls.get(k.host + p);
          if (hit) return { type: 'url', list: hit, entry: k.host + p };
        }
      }
      return null;
    },

    matchIp(ipInput) {
      const ip = normalizeHost(ipInput);
      if (!ip || !isIPv4(ip) || !ips.size) return null;
      const list = ips.get(ip);
      return list ? { type: 'ip', list, entry: ip } : null;
    },

    /** @param {{sha256?:string, sha1?:string}} h */
    matchHash(h) {
      const a = h?.sha256 ? sha256.get(String(h.sha256).toLowerCase()) : null;
      if (a) return { type: 'sha256', list: a, entry: String(h.sha256).toLowerCase() };
      const b = h?.sha1 ? sha1.get(String(h.sha1).toLowerCase()) : null;
      return b ? { type: 'sha1', list: b, entry: String(h.sha1).toLowerCase() } : null;
    },
  };
}

/** An index that matches nothing (used when no lists are imported). */
export const EMPTY_IOC_INDEX = createIocIndex([]);
