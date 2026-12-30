/**
 * Threat-intelligence orchestrator.
 *
 * Guarantees:
 *  1. NOTHING is sent unless the user enabled external lookups AND recorded
 *     consent (settings.threatIntel.enabled + consentVersion).
 *  2. Each provider additionally needs its own toggle, its browser host
 *     permission (requested at runtime) and - where applicable - an API key
 *     from the encrypted vault.
 *  3. Only extracted URLs / domains / public IPs are shared, reduced by the
 *     user's URL-privacy mode, plus (VirusTotal only, if hashing.vtLookup is on)
 *     the SHA-256 of an attachment the user chose to hash. Email text, subject,
 *     sender address and attachment CONTENT never leave the device.
 *  4. Any failure degrades gracefully: the local analysis stays valid.
 */

import * as safeBrowsing from './safe-browsing.js';
import * as virusTotal from './virustotal.js';
import * as urlhaus from './urlhaus.js';
import * as phishtank from './phishtank.js';
import * as abuseipdb from './abuseipdb.js';
import * as rdap from './rdap.js';
import { prepareUrlForSharing, sha256Hex, TiError } from './common.js';
import { ESP_DOMAINS, FREEMAIL_DOMAINS } from '../analyzer/data/lists.js';
import { BRANDS } from '../analyzer/data/brands.js';
import { defangUrl } from '../analyzer/sanitize.js';
import { isPrivateSuffixHost, isIPAddress } from '../analyzer/domain-utils.js';

export const PROVIDER_MODULES = { safeBrowsing, virusTotal, urlhaus, phishtank, abuseipdb, rdap };
export const CONSENT_VERSION = 1;

const WELL_KNOWN = new Set([...BRANDS.flatMap((b) => b.domains), ...ESP_DOMAINS, ...FREEMAIL_DOMAINS]);
const TTL_CLEAN = 2 * 3600_000;
const TTL_LISTED = 12 * 3600_000;
const TTL_DOMAIN = 24 * 3600_000;
const OVERALL_TIMEOUT_MS = 22_000;

const STATUS_MESSAGES = {
  'no-permission': 'Izin browser untuk layanan ini belum diberikan (Pengaturan → Intelijen ancaman).',
  'needs-key': 'Belum ada kunci API tersimpan untuk layanan ini.',
  locked: 'Brankas kunci API terkunci. Buka kuncinya di Pengaturan.',
  'rate-limited': 'Terlalu banyak permintaan, coba lagi nanti.',
  'auth-error': 'Layanan menolak kunci API.',
  error: 'Layanan tidak dapat dihubungi.',
  skipped: 'Tidak ada yang perlu dicek.',
};

/**
 * @param {{
 *   entities:{urls:{href:string,reg:string}[], domains:string[], ips:string[]},
 *   settings:object,
 *   deps:{getSecret:Function, isLocked:Function, hasPermission:Function, cacheGet:Function, cacheSet:Function, appVersion?:string, now?:Function}
 * }} p
 * @returns {Promise<{intel:object|null, status:object}>}
 */
export async function runThreatIntel({ entities, settings, deps }) {
  const ti = settings.threatIntel;
  const status = { used: false, providers: [], urlPrivacy: ti.urlPrivacy, shared: { urls: [], domains: [], ips: [], hashes: [] }, ranAt: Date.now() };
  if (!ti.enabled || ti.consentVersion < CONSENT_VERSION) return { intel: null, status };

  const now = deps.now ? deps.now() : Date.now();
  const intel = { urls: {}, domains: {}, ips: {}, files: {} };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new DOMException('timeout', 'TimeoutError')), OVERALL_TIMEOUT_MS);

  /* ---- build the (minimal) set of things we are willing to share ---- */
  const targets = [];
  const seen = new Set();
  for (const u of entities.urls) {
    if (targets.length >= ti.maxUrls) break;
    if (WELL_KNOWN.has(u.reg)) continue;
    const prepared = prepareUrlForSharing(u.href, ti.urlPrivacy);
    if (!prepared || seen.has(prepared.url)) continue;
    seen.add(prepared.url);
    let host = '';
    try { host = new URL(prepared.url).hostname; } catch { continue; }
    targets.push({ href: u.href, sent: prepared.url, host });
  }
  const domains = entities.domains.filter((d) => d && !WELL_KNOWN.has(d) && !isIPAddress(d) && !isPrivateSuffixHost(d)).slice(0, 4);
  const ips = entities.ips.slice(0, 3);

  const hashes = ti.providers.virusTotal && settings.hashing?.vtLookup ? (entities.hashes || []).slice(0, 4) : [];
  const fileTask = hashes.length ? (async () => {
    const st = { id: 'virusTotal-files', label: 'VirusTotal (hash file)', status: 'ok', message: '', checked: 0, matches: 0 };
    status.providers.push(st);
    try {
      const p = virusTotal;
      if (!(await deps.hasPermission(p.origins))) return finish(st, 'no-permission');
      const apiKey = await deps.getSecret(p.id);
      if (!apiKey) return finish(st, (await deps.isLocked()) ? 'locked' : 'needs-key');
      const found = new Map();
      const todo = [];
      for (const sha of hashes) {
        const hit = await deps.cacheGet(`vtfile:${sha}`);
        if (hit) found.set(sha, hit); else todo.push(sha);
      }
      if (todo.length) {
        const fresh = await p.checkFiles({ hashes: todo, apiKey, signal: ctrl.signal });
        const store = {};
        for (const [sha, r] of fresh) { found.set(sha, r); store[`vtfile:${sha}`] = { exp: now + (r.malicious > 0 ? TTL_LISTED : TTL_CLEAN), value: r }; status.shared.hashes.push(sha); }
        if (Object.keys(store).length) await deps.cacheSet(store);
      }
      for (const [sha, r] of found) { intel.files[sha] = r; if (r.malicious > 0) st.matches++; }
      st.checked = found.size;
      return st;
    } catch (err) {
      if (err instanceof TiError) {
        const map = { auth: 'auth-error', 'rate-limit': 'rate-limited', locked: 'locked', permission: 'no-permission' };
        return finish(st, map[err.kind] || 'error', err.message);
      }
      return finish(st, 'error');
    }
  })() : null;

  const tasks = Object.values(PROVIDER_MODULES)
    .filter((p) => ti.providers[p.id])
    .map(async (p) => {
      const st = { id: p.id, label: p.label, status: 'ok', message: '', checked: 0, matches: 0 };
      status.providers.push(st);
      try {
        if (!(await deps.hasPermission(p.origins))) return finish(st, 'no-permission');
        const apiKey = (p.needsKey || p.id === 'phishtank') ? await deps.getSecret(p.id) : null;
        if (p.needsKey && !apiKey) return finish(st, (await deps.isLocked()) ? 'locked' : 'needs-key');

        if (p.id === 'rdap') {
          if (!domains.length) return finish(st, 'skipped');
          const cached = {};
          const todo = [];
          for (const d of domains) {
            const hit = await deps.cacheGet(`rdap:${d}`);
            if (hit) cached[d] = hit; else todo.push(d);
          }
          const fresh = todo.length ? await p.check({ domains: todo, signal: ctrl.signal, now }) : new Map();
          const store = {};
          for (const [d, r] of fresh) { cached[d] = r; store[`rdap:${d}`] = { exp: now + TTL_DOMAIN, value: r }; }
          if (Object.keys(store).length) await deps.cacheSet(store);
          for (const [d, r] of Object.entries(cached)) if (Number.isFinite(r.ageDays)) intel.domains[d] = r;
          status.shared.domains.push(...todo);
          st.checked = domains.length;
          return st;
        }

        if (p.id === 'abuseipdb') {
          if (!ips.length) return finish(st, 'skipped');
          const res = await p.check({ ips, apiKey, signal: ctrl.signal });
          for (const [ip, r] of res) { intel.ips[ip] = r; if (r.abuseScore >= 25) st.matches++; }
          status.shared.ips.push(...ips);
          st.checked = res.size;
          return st;
        }

        /* URL providers */
        if (!targets.length) return finish(st, 'skipped');
        const cachedResults = new Map();
        const todo = [];
        for (const t of targets) {
          const key = `${p.id}:${await sha256Hex(`${ti.urlPrivacy}|${t.sent}`)}`;
          const hit = await deps.cacheGet(key);
          if (hit) cachedResults.set(t.href, hit); else todo.push({ ...t, key });
        }
        let fresh = new Map();
        if (todo.length) {
          const args = { targets: todo, apiKey, signal: ctrl.signal, appVersion: deps.appVersion, domainOnly: ti.urlPrivacy === 'domain-only' };
          fresh = await p.check(args);
          const store = {};
          for (const t of todo) {
            const r = fresh.get(t.href);
            if (!r) continue;
            const listed = r.matched || r.listed || r.malicious > 0 || r.suspicious > 0;
            store[t.key] = { exp: now + (listed ? TTL_LISTED : TTL_CLEAN), value: r };
          }
          if (Object.keys(store).length) await deps.cacheSet(store);
          for (const t of todo) if (fresh.has(t.href)) status.shared.urls.push(defangUrl(t.sent, 120));
        }
        for (const [href, r0] of [...cachedResults, ...fresh]) {
          let r = r0;
          if (p.id === 'virusTotal' && settings.redirects?.vtChain === false && (r0.finalUrl || r0.chain)) { const { finalUrl, chain, ...rest } = r0; r = rest; }
          (intel.urls[href] ||= {})[p.id] = r;
          if (r.matched || r.listed || r.malicious > 0) st.matches++;
        }
        st.checked = cachedResults.size + fresh.size;
        return st;
      } catch (err) {
        if (err instanceof TiError) {
          const map = { auth: 'auth-error', 'rate-limit': 'rate-limited', locked: 'locked', permission: 'no-permission' };
          return finish(st, map[err.kind] || 'error', err.message);
        }
        return finish(st, 'error');
      }
    });

  await Promise.allSettled([...tasks, fileTask].filter(Boolean));
  clearTimeout(timer);
  status.used = status.providers.some((s) => s.status === 'ok' && s.checked > 0);
  status.shared.urls = [...new Set(status.shared.urls)].slice(0, 20);
  status.shared.domains = [...new Set(status.shared.domains)].slice(0, 10);
  status.shared.ips = [...new Set(status.shared.ips)].slice(0, 5);
  status.shared.hashes = [...new Set(status.shared.hashes)].slice(0, 4);
  return { intel: status.used ? intel : null, status };
}

function finish(st, state, message) {
  st.status = state;
  st.message = message || STATUS_MESSAGES[state] || '';
  return st;
}

/**
 * "Test connection" for the settings page. Uses a fixed, public, harmless test
 * target (never user data).
 */
export async function testProvider(providerId, deps) {
  const p = PROVIDER_MODULES[providerId];
  if (!p) return { ok: false, message: 'Penyedia tidak dikenal.' };
  try {
    if (!(await deps.hasPermission(p.origins))) return { ok: false, message: STATUS_MESSAGES['no-permission'] };
    const apiKey = (p.needsKey || providerId === 'phishtank') ? await deps.getSecret(providerId) : null;
    if (p.needsKey && !apiKey) return { ok: false, message: (await deps.isLocked()) ? STATUS_MESSAGES.locked : STATUS_MESSAGES['needs-key'] };
    const t = [{ href: 'https://example.com/', sent: 'https://example.com/', host: 'example.com' }];
    if (providerId === 'abuseipdb') await p.check({ ips: ['8.8.8.8'], apiKey });
    else if (providerId === 'rdap') await p.check({ domains: ['example.com'] });
    else await p.check({ targets: t, apiKey, appVersion: deps.appVersion });
    return { ok: true, message: 'Koneksi dan kunci berfungsi.' };
  } catch (err) {
    if (err instanceof TiError) return { ok: false, message: err.message };
    return { ok: false, message: 'Pengujian gagal.' };
  }
}
