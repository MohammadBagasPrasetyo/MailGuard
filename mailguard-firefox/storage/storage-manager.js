/**
 * Storage manager (chrome.storage wrapper).
 *
 * Privacy design:
 *  - Settings, statistics and history live in chrome.storage.local and never
 *    leave the device (no chrome.storage.sync).
 *  - Email BODIES and full URLs are never persisted. History keeps only what
 *    the user allows via privacy.historyDetail:
 *        'standard' sender address + subject (truncated) + score + finding titles
 *        'minimal'  sender DOMAIN + score + finding titles (no subject, no address)
 *        'off'      nothing; only aggregate counters and the last-scan summary
 *  - API keys are NOT stored here (see key-vault.js).
 */

import { INDICATORS } from '../analyzer/config.js';
import { safeText } from '../analyzer/sanitize.js';
import { cleanCustomSites } from '../background/sites.js';

const K = {
  settings: 'mg.settings',
  stats: 'mg.stats',
  history: 'mg.history',
  lastScan: 'mg.lastScan',
  tiCache: 'mg.tiCache',
  fpSession: 'mg.fpSession',
  reportsSession: 'mg.reportsSession',
};

export const CONSENT_VERSION = 1;

export const PROVIDERS = ['safeBrowsing', 'virusTotal', 'urlhaus', 'phishtank', 'abuseipdb', 'rdap'];

export const DEFAULT_SETTINGS = Object.freeze({
  schema: 1,
  autoScan: true,
  showPanel: true,
  sensitivity: 'balanced',
  fetchHeaders: true,
  weights: {},
  disabledIndicators: [],
  trustedDomains: [],
  protectedDomains: [],
  blocklist: [],
  threatIntel: {
    enabled: false,
    consentVersion: 0,
    consentAt: 0,
    urlPrivacy: 'strip-query',
    maxUrls: 8,
    providers: { safeBrowsing: false, virusTotal: false, urlhaus: false, phishtank: false, abuseipdb: false, rdap: false },
  },
  privacy: { historyDetail: 'standard', historyLimit: 200 },
  // Attachment hashing: on demand by default. vtLookup shares only the SHA-256 (never the file).
  hashing: { auto: false, maxMB: 25, vtLookup: true },
  // Redirects: vtChain reuses the VirusTotal URL report (needs TI consent). active = on-demand tracing, off by default.
  redirects: { vtChain: true, active: false },
  // Highlighter-pen marks on dangerous links/text in the open email (display only).
  highlight: { enabled: true, levels: ['moderate', 'high', 'critical'] },
  // Extra webmail origins the user opted into (managed only via MG_ENABLE_SITE / MG_DISABLE_SITE).
  customSites: [],
});

const clone = (o) => JSON.parse(JSON.stringify(o));
const area = () => chrome.storage.local;
const session = () => chrome.storage.session;

async function get(key, fallback) {
  const r = await area().get(key);
  return r[key] ?? fallback;
}
const set = (key, value) => area().set({ [key]: value });

/* ------------------------------ settings ------------------------------ */

function cleanDomainList(list, { allowPath = false, max = 500 } = {}) {
  const out = new Set();
  for (const v of Array.isArray(list) ? list : String(list || '').split(/[\s,;]+/)) {
    let s = String(v).trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[?#]/)[0];
    if (!allowPath) s = s.split('/')[0];
    s = s.replace(/^\*\./, '').replace(/\/$/, '');
    const host = s.split('/')[0];
    if (!/^[a-z0-9.-]+$/.test(host) || !host.includes('.') || host.startsWith('.') || host.length > 253) continue;
    out.add(s.slice(0, 300));
    if (out.size >= max) break;
  }
  return [...out];
}

/** Validate/clamp an (partial) settings object. Unknown keys are dropped. */
export function sanitizeSettings(input, base = DEFAULT_SETTINGS) {
  const s = clone(base);
  const i = input || {};
  const bool = (v, d) => (typeof v === 'boolean' ? v : d);
  s.autoScan = bool(i.autoScan, s.autoScan);
  s.showPanel = bool(i.showPanel, s.showPanel);
  s.fetchHeaders = bool(i.fetchHeaders, s.fetchHeaders);
  if (['low', 'balanced', 'high'].includes(i.sensitivity)) s.sensitivity = i.sensitivity;

  if (i.weights && typeof i.weights === 'object') {
    s.weights = {};
    for (const [id, v] of Object.entries(i.weights)) {
      const n = Number(v);
      if (INDICATORS[id] && Number.isFinite(n) && n >= 0 && n <= 100 && n !== INDICATORS[id].weight) s.weights[id] = Math.round(n * 10) / 10;
    }
  }
  if (Array.isArray(i.disabledIndicators)) s.disabledIndicators = i.disabledIndicators.filter((id) => INDICATORS[id]).slice(0, 200);
  if ('trustedDomains' in i) s.trustedDomains = cleanDomainList(i.trustedDomains);
  if ('protectedDomains' in i) s.protectedDomains = cleanDomainList(i.protectedDomains, { max: 100 });
  if ('blocklist' in i) s.blocklist = cleanDomainList(i.blocklist, { allowPath: true });

  if (i.threatIntel && typeof i.threatIntel === 'object') {
    const t = i.threatIntel;
    const cur = s.threatIntel;
    cur.enabled = bool(t.enabled, cur.enabled);
    if (Number.isFinite(Number(t.consentVersion))) cur.consentVersion = Math.max(0, Math.floor(Number(t.consentVersion)));
    if (Number.isFinite(Number(t.consentAt))) cur.consentAt = Math.max(0, Math.floor(Number(t.consentAt)));
    if (['domain-only', 'strip-query', 'full'].includes(t.urlPrivacy)) cur.urlPrivacy = t.urlPrivacy;
    if (Number.isFinite(Number(t.maxUrls))) cur.maxUrls = Math.min(20, Math.max(1, Math.floor(Number(t.maxUrls))));
    if (t.providers && typeof t.providers === 'object') {
      for (const p of PROVIDERS) if (typeof t.providers[p] === 'boolean') cur.providers[p] = t.providers[p];
    }
    // Enabling external lookups without recorded consent is impossible.
    if (cur.enabled && cur.consentVersion < CONSENT_VERSION) cur.enabled = false;
  }
  if (i.privacy && typeof i.privacy === 'object') {
    if (['standard', 'minimal', 'off'].includes(i.privacy.historyDetail)) s.privacy.historyDetail = i.privacy.historyDetail;
    if (Number.isFinite(Number(i.privacy.historyLimit))) s.privacy.historyLimit = Math.min(1000, Math.max(10, Math.floor(Number(i.privacy.historyLimit))));
  }
  if (i.hashing && typeof i.hashing === 'object') {
    s.hashing.auto = bool(i.hashing.auto, s.hashing.auto);
    s.hashing.vtLookup = bool(i.hashing.vtLookup, s.hashing.vtLookup);
    if (Number.isFinite(Number(i.hashing.maxMB))) s.hashing.maxMB = Math.min(50, Math.max(1, Math.floor(Number(i.hashing.maxMB))));
  }
  if (i.redirects && typeof i.redirects === 'object') {
    s.redirects.vtChain = bool(i.redirects.vtChain, s.redirects.vtChain);
    s.redirects.active = bool(i.redirects.active, s.redirects.active);
  }
  if (i.highlight && typeof i.highlight === 'object') {
    s.highlight.enabled = bool(i.highlight.enabled, s.highlight.enabled);
    if (Array.isArray(i.highlight.levels)) s.highlight.levels = ['moderate', 'high', 'critical'].filter((l) => i.highlight.levels.includes(l));
  }
  if ('customSites' in i) s.customSites = cleanCustomSites(i.customSites);
  return s;
}

export async function getSettings() {
  const stored = await get(K.settings, null);
  return sanitizeSettings(stored || {}, DEFAULT_SETTINGS);
}

export async function updateSettings(patch) {
  const current = await getSettings();
  // merge nested objects shallowly so partial patches work
  const merged = {
    ...patch,
    threatIntel: patch?.threatIntel ? { ...current.threatIntel, ...patch.threatIntel, providers: { ...current.threatIntel.providers, ...(patch.threatIntel.providers || {}) } } : current.threatIntel,
    privacy: patch?.privacy ? { ...current.privacy, ...patch.privacy } : current.privacy,
    hashing: patch?.hashing ? { ...current.hashing, ...patch.hashing } : current.hashing,
    redirects: patch?.redirects ? { ...current.redirects, ...patch.redirects } : current.redirects,
    highlight: patch?.highlight ? { ...current.highlight, ...patch.highlight } : current.highlight,
  };
  const next = sanitizeSettings({ ...current, ...merged }, DEFAULT_SETTINGS);
  await set(K.settings, next);
  return next;
}

/** Replace the opted-in webmail origins (callers verify the matching permission first). */
export async function setCustomSites(list) {
  const current = await getSettings();
  const next = sanitizeSettings({ ...current, customSites: list }, DEFAULT_SETTINGS);
  await set(K.settings, next);
  return next;
}

export async function resetSettings() {
  await set(K.settings, clone(DEFAULT_SETTINGS));
  return getSettings();
}

/* ------------------------------ stats / history ------------------------------ */

const emptyStats = () => ({ total: 0, safe: 0, suspicious: 0, phishing: 0, critical: 0, since: Date.now() });

export const getStats = async () => ({ ...emptyStats(), ...(await get(K.stats, {})) });
export const getLastScan = () => get(K.lastScan, null);
export const getHistory = () => get(K.history, []);

function bucket(level) {
  return { LOW: 'safe', MODERATE: 'suspicious', HIGH: 'phishing', CRITICAL: 'phishing' }[level] || 'safe';
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
}

function applyStats(stats, level, sign) {
  const b = bucket(level);
  stats[b] = Math.max(0, stats[b] + sign);
  if (level === 'CRITICAL') stats.critical = Math.max(0, stats.critical + sign);
}

/**
 * Persist the outcome of an analysis: aggregate counters, last scan, history.
 * Re-scans of the same message update (not duplicate) counters and history.
 * @returns {Promise<{fp:string, isNew:boolean}>}
 */
export async function recordAnalysis(report, settings) {
  const detail = settings.privacy.historyDetail;
  const fp = await sha256Hex(report.messageKey || `${report.email.senderEmail}|${report.email.subject}|${report.email.date}`);

  const [stats, history, fpMap] = await Promise.all([
    getStats(), getHistory(),
    session().get(K.fpSession).then((r) => r[K.fpSession] || {}),
  ]);

  const existing = history.find((h) => h.fp === fp);
  const prevLevel = fpMap[fp] || existing?.level || null;
  const isNew = !prevLevel;
  if (prevLevel) { if (prevLevel !== report.risk.level) { applyStats(stats, prevLevel, -1); applyStats(stats, report.risk.level, +1); } }
  else { stats.total += 1; applyStats(stats, report.risk.level, +1); }

  fpMap[fp] = report.risk.level;
  const keys = Object.keys(fpMap);
  if (keys.length > 1000) for (const k of keys.slice(0, keys.length - 1000)) delete fpMap[k];

  const entry = {
    id: report.id, fp, ts: report.createdAt, score: report.risk.score, level: report.risk.level,
    senderDomain: report.email.senderDomain,
    findings: report.findings.filter((f) => f.points >= 6).slice(0, 6).map((f) => ({ id: f.id, title: f.title, severity: f.severity })),
    urlCount: report.urls.length, attachmentCount: report.attachments.length,
    intel: !!report.coverage.intel, headers: !!report.coverage.headers,
  };
  if (detail === 'standard') {
    entry.senderEmail = report.email.senderEmail;
    entry.subject = safeText(report.email.subject, 120);
  }

  let nextHistory = history;
  if (detail !== 'off') {
    nextHistory = [entry, ...history.filter((h) => h.fp !== fp)].slice(0, settings.privacy.historyLimit);
  } else if (history.length) {
    nextHistory = [];
  }

  await Promise.all([
    set(K.stats, stats),
    set(K.history, nextHistory),
    set(K.lastScan, { ts: report.createdAt, score: report.risk.score, level: report.risk.level, senderDomain: detail === 'off' ? '' : report.email.senderDomain }),
    session().set({ [K.fpSession]: fpMap }),
  ]);
  return { fp, isNew };
}

export async function clearHistory() { await set(K.history, []); }
export async function resetStats() { await set(K.stats, emptyStats()); await area().remove(K.lastScan); }

export async function exportHistory() {
  const [history, stats, settings] = await Promise.all([getHistory(), getStats(), getSettings()]);
  // never export API keys (they are not here) - only history, counters and non-secret settings
  return { exportedAt: new Date().toISOString(), format: 'mailguard-export-v1', stats, history, settings };
}

/* ------------------------------ session report cache ------------------------------ */

export async function saveSessionReport(tabId, report) {
  const all = (await session().get(K.reportsSession))[K.reportsSession] || {};
  all[String(tabId ?? 'none')] = report;
  const keys = Object.keys(all);
  if (keys.length > 12) for (const k of keys.slice(0, keys.length - 12)) delete all[k];
  all.latest = report;
  await session().set({ [K.reportsSession]: all });
}

export async function getSessionReport(tabId) {
  const all = (await session().get(K.reportsSession))[K.reportsSession] || {};
  return (tabId != null && all[String(tabId)]) || all.latest || null;
}

/* ------------------------------ threat-intel cache ------------------------------ */

const TI_CAP = 500;

export async function getTiCache(key) {
  const cache = await get(K.tiCache, {});
  const hit = cache[key];
  if (hit && hit.exp > Date.now()) return hit.value;
  return undefined;
}

export async function setTiCache(entries) {
  const cache = await get(K.tiCache, {});
  const now = Date.now();
  for (const [k, v] of Object.entries(entries)) cache[k] = v;
  for (const k of Object.keys(cache)) if (cache[k].exp <= now) delete cache[k];
  const keys = Object.keys(cache);
  if (keys.length > TI_CAP) for (const k of keys.sort((a, b) => cache[a].exp - cache[b].exp).slice(0, keys.length - TI_CAP)) delete cache[k];
  await set(K.tiCache, cache);
}

export const clearTiCache = () => area().remove(K.tiCache);

/** Remove everything MailGuard stored, including encrypted API keys. */
export async function clearAllData() {
  await area().clear();
  await session().clear();
}
