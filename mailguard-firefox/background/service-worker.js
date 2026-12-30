/**
 * MailGuard service worker (Manifest V3, ES module).
 *
 * Responsibilities
 *  - single entry point for analysis: content scripts / dashboard send an
 *    extracted email payload, the worker runs the local detection engine,
 *    stores the outcome and returns a structured report;
 *  - optional, consent-gated threat-intelligence enrichment (phase 2, in the
 *    background) that re-scores the report and pushes an update;
 *  - settings, API-key vault and data management for extension pages.
 *
 * Security
 *  - every message is authenticated by sender: content scripts may only
 *    request analysis / read minimal config; everything else is restricted to
 *    MailGuard's own extension pages;
 *  - there is no message that returns an API key;
 *  - the worker never logs email content.
 */

import { analyzeEmail, collectEntities } from '../analyzer/engine.js';
import * as Store from '../storage/storage-manager.js';
import * as Vault from '../storage/key-vault.js';
import { runThreatIntel, testProvider } from '../threat-intelligence/index.js';
import { createIocIndex, EMPTY_IOC_INDEX } from '../analyzer/ioc-matcher.js';
import { createIocStore, IOC_VERSION_KEY } from '../ioc/store.js';
import { analyzeUrls } from '../analyzer/url-analyzer.js';
import { defangUrl } from '../analyzer/sanitize.js';
import { createTracer, createWebRequestObserver } from './redirect-tracer.js';
import { KNOWN_MAIL_MATCHES, isKnownMailUrl, isCustomMailUrl, normalizeOrigin, originPattern, scriptId } from './sites.js';

const APP_VERSION = chrome.runtime.getManifest().version;
const EXT_ORIGIN = chrome.runtime.getURL('');
const BADGE_COLORS = { LOW: '#1f9d55', MODERATE: '#c98a00', HIGH: '#e8590c', CRITICAL: '#d6293e' };

const tiDeps = {
  getSecret: (p) => Vault.getSecret(p),
  isLocked: async () => (await Vault.status()).locked,
  hasPermission: (origins) => chrome.permissions.contains({ origins }),
  cacheGet: Store.getTiCache,
  cacheSet: Store.setTiCache,
  appVersion: APP_VERSION,
};

/* ------------------------------ redirect tracing (opt-in) ------------------------------ */

const traceObserver = createWebRequestObserver(EXT_ORIGIN);
traceObserver.register(); // must run synchronously at start-up; no-op until the optional permission is granted
chrome.permissions.onAdded?.addListener(() => { traceObserver.register(); });
const tracer = createTracer({ observer: traceObserver });
const LINKS_KEY = 'mg.links';
const TRACE_PERMS = { permissions: ['webRequest'], origins: ['http://*/*', 'https://*/*'] };

/** Raw link targets stay inside the extension (session storage, trusted contexts only). */
async function rememberLinks(report) {
  try {
    const all = (await chrome.storage.session.get(LINKS_KEY))[LINKS_KEY] || {};
    all[report.id] = report.urls.map((u) => u.rawHref || '');
    for (const k of Object.keys(all).slice(0, Math.max(0, Object.keys(all).length - 12))) delete all[k];
    await chrome.storage.session.set({ [LINKS_KEY]: all });
  } catch { /* tracing simply stays unavailable for this report */ }
}

async function traceLink(reportId, index) {
  const settings = await Store.getSettings();
  if (!settings.redirects.active) return { ok: false, error: 'disabled', message: 'Penelusuran pengalihan sedang nonaktif. Aktifkan di Pengaturan → Pengalihan.' };
  if (!(await chrome.permissions.contains(TRACE_PERMS))) return { ok: false, error: 'no-permission', message: 'Izin browser untuk penelusuran pengalihan belum diberikan.' };
  traceObserver.register();
  const all = (await chrome.storage.session.get(LINKS_KEY))[LINKS_KEY] || {};
  const href = Number.isInteger(index) ? (all[reportId] || [])[index] : '';
  if (!href) return { ok: false, error: 'unknown-link', message: 'Tautan itu sudah tidak tersedia. Periksa ulang email ini.' };

  const r = await tracer.trace(href);
  const fin = r.finalUrl || r.lastUrl || null;
  const out = {
    status: r.status, reason: r.reason || null, httpStatus: r.httpStatus || null, redirected: !!r.redirected,
    hops: r.hops.map((x) => ({ from: defangUrl(x.from, 110), to: defangUrl(x.to, 110), status: x.status })),
    final: fin ? defangUrl(fin, 150) : null, flags: [], listed: null,
  };
  if (fin) {
    const ioc = await getIocIndex();
    let host = '';
    try { host = new URL(fin).hostname; } catch { /* ignore */ }
    const m = ioc.matchUrl(fin) || ioc.matchDomain(host) || ioc.matchIp(host);
    if (m) out.listed = m.list;
    const a = analyzeUrls({ links: [{ href: fin, text: '' }] }, { ...engineContext(settings), ioc });
    out.flags = (a.urls[0]?.flags || []).map((f) => f.detail).slice(0, 4);
  }
  return { ok: true, trace: out };
}

/* ------------------------------ lifecycle ------------------------------ */

/** Least privilege: content scripts must not read MailGuard storage directly. */
async function hardenStorage() {
  try {
    await chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch { /* older Chrome: default is already trusted-only for session */ }
}
hardenStorage();

chrome.runtime.onInstalled.addListener(async (details) => {
  await hardenStorage();
  const stored = await chrome.storage.local.get('mg.settings');
  if (!stored['mg.settings']) await Store.resetSettings();
  await syncSites().catch(() => {});
  if (details.reason === 'install') chrome.runtime.openOptionsPage();
});

/* ------------------------------ helpers ------------------------------ */

const isExtensionPage = (sender) => sender.id === chrome.runtime.id && typeof sender.url === 'string' && sender.url.startsWith(EXT_ORIGIN);
/** Content script on a supported webmail page: built-in site, or one the user opted into. */
async function isMailContent(sender) {
  if (sender.id !== chrome.runtime.id || !sender.tab) return false;
  const url = sender.url || '';
  if (isKnownMailUrl(url)) return true;
  return isCustomMailUrl(url, (await Store.getSettings()).customSites);
}

/** What content scripts need to know (never secrets). */
function mailConfig(s) {
  return {
    autoScan: s.autoScan, showPanel: s.showPanel, fetchHeaders: s.fetchHeaders,
    hashing: { auto: s.hashing.auto, maxMB: s.hashing.maxMB },
    highlight: { enabled: s.highlight.enabled, levels: s.highlight.levels },
  };
}

const contentFiles = () => chrome.runtime.getManifest().content_scripts[0];

/** Inject the content scripts (and their CSS) into one tab, once. */
async function injectInto(tabId) {
  const cs = contentFiles();
  await chrome.scripting.executeScript({ target: { tabId }, files: cs.js });
  if (cs.css?.length) await chrome.scripting.insertCSS({ target: { tabId }, files: cs.css }).catch(() => {});
}

/* ---- opt-in webmail sites (one origin at a time, never "all sites") ---- */

async function registerSite(origin) {
  const cs = contentFiles();
  const id = scriptId(origin);
  try { await chrome.scripting.unregisterContentScripts({ ids: [id] }); } catch { /* not registered */ }
  await chrome.scripting.registerContentScripts([{
    id, matches: [originPattern(origin)], js: cs.js, css: cs.css || [], runAt: 'document_idle', allFrames: false, persistAcrossSessions: true,
  }]);
}

async function unregisterSite(origin) {
  try { await chrome.scripting.unregisterContentScripts({ ids: [scriptId(origin)] }); } catch { /* not registered */ }
}

/** Keep registrations in step with the saved list and the permissions the user still holds. */
async function syncSites() {
  const settings = await Store.getSettings();
  const keep = [];
  for (const origin of settings.customSites) {
    if (await chrome.permissions.contains({ origins: [originPattern(origin)] })) {
      keep.push(origin);
      await registerSite(origin).catch(() => {});
    } else {
      await unregisterSite(origin);
    }
  }
  if (keep.length !== settings.customSites.length) await Store.setCustomSites(keep);
}


/** Strip internals before anything is sent to a UI or stored in session storage. */
function publicReport(report) {
  return { ...report, urls: report.urls.map(({ rawHref, ...u }) => u) };
}

function engineContext(settings) {
  return {
    weights: settings.weights,
    sensitivity: settings.sensitivity,
    disabledIndicators: settings.disabledIndicators,
    trustedDomains: settings.trustedDomains,
    protectedDomains: settings.protectedDomains,
    blocklist: settings.blocklist,
  };
}

/* Imported threat lists (IndexedDB). The in-memory index is rebuilt whenever the dashboard bumps the stored version. */
const iocStore = createIocStore();
let iocCache = { version: null, index: EMPTY_IOC_INDEX };

async function getIocIndex() {
  try {
    const version = (await chrome.storage.local.get(IOC_VERSION_KEY))[IOC_VERSION_KEY] ?? 0;
    if (iocCache.version === version) return iocCache.index;
    const lists = await iocStore.loadEnabled();
    iocCache = { version, index: lists.length ? createIocIndex(lists) : EMPTY_IOC_INDEX };
    return iocCache.index;
  } catch {
    return EMPTY_IOC_INDEX; // lists unavailable: local heuristics still run
  }
}

function intelWanted(settings) {
  const t = settings.threatIntel;
  return t.enabled && t.consentVersion >= Store.CONSENT_VERSION && Object.values(t.providers).some(Boolean);
}

function setBadge(tabId, report) {
  if (tabId == null) return;
  chrome.action.setBadgeText({ tabId, text: String(report.risk.score) }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLORS[report.risk.level] || '#555' }).catch(() => {});
  chrome.action.setTitle({ tabId, title: `MailGuard: ${report.risk.score}/100 - ${report.risk.label}` }).catch(() => {});
}

function clearBadge(tabId) {
  if (tabId == null) return;
  chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
  chrome.action.setTitle({ tabId, title: 'MailGuard' }).catch(() => {});
}

function notifyUpdate(tabId, report) {
  const msg = { type: 'MG_REPORT_UPDATED', report };
  if (tabId != null) chrome.tabs.sendMessage(tabId, msg).catch(() => {});
  chrome.runtime.sendMessage(msg).catch(() => {});
}

async function broadcastConfig(settings) {
  const config = mailConfig(settings);
  const tabs = await chrome.tabs.query({ url: [...KNOWN_MAIL_MATCHES, ...settings.customSites.map(originPattern)] });
  for (const t of tabs) chrome.tabs.sendMessage(t.id, { type: 'MG_CONFIG_CHANGED', config }).catch(() => {});
}

/* ------------------------------ analysis ------------------------------ */

async function handleAnalyze(payload, trigger, tabId) {
  const settings = await Store.getSettings();
  const local = analyzeEmail(payload, { ...engineContext(settings), ioc: await getIocIndex() });
  local.trigger = trigger;
  const wantIntel = intelWanted(settings);
  local.intel = { used: false, providers: [], pending: wantIntel };

  await Store.recordAnalysis(local, settings);
  await rememberLinks(local);
  const pub = publicReport(local);
  await Store.saveSessionReport(tabId, pub);
  setBadge(tabId, local);

  if (wantIntel) enrichInBackground({ payload, local, settings, tabId });
  return pub;
}

/** Phase 2: threat intelligence. Runs after the local result has already been delivered. */
async function enrichInBackground({ payload, local, settings, tabId }) {
  try {
    const entities = collectEntities(local, { maxUrls: settings.threatIntel.maxUrls });
    const { intel, status } = await runThreatIntel({ entities, settings, deps: tiDeps });
    const updated = analyzeEmail(payload, { ...engineContext(settings), ioc: await getIocIndex(), intel, intelStatus: status });
    updated.id = local.id;
    updated.createdAt = local.createdAt;
    updated.trigger = local.trigger;
    await Store.recordAnalysis(updated, settings);
    const pub = publicReport(updated);
    await Store.saveSessionReport(tabId, pub);
    setBadge(tabId, updated);
    notifyUpdate(tabId, pub);
  } catch {
    const pub = publicReport({ ...local, intel: { used: false, providers: [], error: 'Pengecekan intelijen ancaman gagal; hasil analisis lokal tidak berubah.' } });
    await Store.saveSessionReport(tabId, pub);
    notifyUpdate(tabId, pub);
  }
}

/* ------------------------------ scan the active webmail tab ------------------------------ */

async function findMailTab() {
  const patterns = [...KNOWN_MAIL_MATCHES, ...(await Store.getSettings()).customSites.map(originPattern)];
  const active = await chrome.tabs.query({ url: patterns, active: true, lastFocusedWindow: true });
  if (active[0]) return active[0];
  const any = await chrome.tabs.query({ url: patterns });
  return any[0] || null;
}

async function scanTab(tabId) {
  const send = () => chrome.tabs.sendMessage(tabId, { type: 'MG_SCAN_NOW' });
  try {
    return await send();
  } catch {
    // Content script not present (tab opened before install / extension reload): inject, then retry once.
    await injectInto(tabId);
    await new Promise((r) => setTimeout(r, 150));
    return send();
  }
}

/* ------------------------------ message router ------------------------------ */

const PROVIDER_IDS = new Set(Store.PROVIDERS);

async function route(msg, sender) {
  const page = isExtensionPage(sender);
  const mail = await isMailContent(sender);
  if (!msg || typeof msg.type !== 'string') return { ok: false, error: 'bad-request' };

  /* ---- allowed for webmail content scripts ---- */
  switch (msg.type) {
    case 'MG_GET_CONFIG': {
      if (!mail && !page) return deny();
      const s = await Store.getSettings();
      return { ok: true, config: mailConfig(s) };
    }
    case 'MG_ANALYZE': {
      if (!mail && !page) return deny();
      if (!msg.payload || typeof msg.payload !== 'object') return { ok: false, error: 'bad-payload' };
      const trigger = ['auto', 'manual', 'manual-paste', 'hash', 'headers'].includes(msg.trigger) ? msg.trigger : 'manual';
      const report = await handleAnalyze(msg.payload, trigger, mail ? sender.tab.id : null);
      return { ok: true, report };
    }
    case 'MG_TRACE_REDIRECT': {
      if (!mail && !page) return deny();
      return traceLink(String(msg.reportId || ''), Number(msg.index));
    }
    case 'MG_EMAIL_CLOSED': {
      if (!mail) return deny();
      clearBadge(sender.tab.id);
      return { ok: true };
    }
    default:
  }

  /* ---- everything else: MailGuard's own pages only ---- */
  if (!page) return deny();

  switch (msg.type) {
    case 'MG_GET_STATE': {
      const [settings, stats, lastScan, history, vault, report] = await Promise.all([
        Store.getSettings(), Store.getStats(), Store.getLastScan(), Store.getHistory(), Vault.status(),
        Store.getSessionReport(Number.isInteger(msg.tabId) ? msg.tabId : null),
      ]);
      return { ok: true, settings, stats, lastScan, history, vault, report, version: APP_VERSION };
    }
    case 'MG_GET_REPORT':
      return { ok: true, report: await Store.getSessionReport(Number.isInteger(msg.tabId) ? msg.tabId : null) };

    case 'MG_SCAN_ACTIVE_TAB': {
      const tab = await findMailTab();
      if (!tab) return { ok: false, error: 'no-mail-tab' };
      const res = await scanTab(tab.id);
      return res || { ok: false, error: 'no-response' };
    }

    case 'MG_SITE_STATUS': {
      const url = String(msg.url || '');
      if (isKnownMailUrl(url)) return { ok: true, status: 'builtin', origin: normalizeOrigin(url) };
      const origin = normalizeOrigin(url);
      if (!origin) return { ok: true, status: 'none', origin: null };
      return { ok: true, status: isCustomMailUrl(url, (await Store.getSettings()).customSites) ? 'custom' : 'candidate', origin };
    }
    case 'MG_ENABLE_SITE': {
      // The popup requested the origin permission inside a click; verify it before registering anything.
      const origin = normalizeOrigin(msg.origin);
      if (!origin || isKnownMailUrl(origin)) return { ok: false, error: 'bad-origin' };
      if (!(await chrome.permissions.contains({ origins: [originPattern(origin)] }))) return { ok: false, error: 'permission-missing' };
      const cur = await Store.getSettings();
      if (!cur.customSites.includes(origin) && cur.customSites.length >= 50) return { ok: false, error: 'too-many-sites' };
      await registerSite(origin);
      const next = await Store.setCustomSites([...new Set([...cur.customSites, origin])]);
      if (Number.isInteger(msg.tabId)) { try { await injectInto(msg.tabId); } catch { /* page not injectable */ } }
      return { ok: true, customSites: next.customSites };
    }
    case 'MG_DISABLE_SITE': {
      const origin = normalizeOrigin(msg.origin);
      if (!origin) return { ok: false, error: 'bad-origin' };
      await unregisterSite(origin);
      try { await chrome.permissions.remove({ origins: [originPattern(origin)] }); } catch { /* already gone */ }
      const cur = await Store.getSettings();
      const next = await Store.setCustomSites(cur.customSites.filter((o) => o !== origin));
      return { ok: true, customSites: next.customSites };
    }

    case 'MG_SET_SETTINGS': {
      // customSites are managed only by MG_ENABLE_SITE / MG_DISABLE_SITE (they must match granted permissions)
      const { customSites: _ignored, ...safePatch } = msg.patch || {};
      const next = await Store.updateSettings(safePatch);
      await broadcastConfig(next);
      return { ok: true, settings: next };
    }
    case 'MG_RESET_SETTINGS': {
      for (const origin of (await Store.getSettings()).customSites) {
        await unregisterSite(origin);
        try { await chrome.permissions.remove({ origins: [originPattern(origin)] }); } catch { /* already gone */ }
      }
      const next = await Store.resetSettings();
      await broadcastConfig(next);
      return { ok: true, settings: next };
    }

    case 'MG_SET_SECRET': {
      if (!PROVIDER_IDS.has(msg.provider)) return { ok: false, error: 'unknown-provider' };
      await Vault.setSecret(msg.provider, msg.value);
      return { ok: true, vault: await Vault.status() };
    }
    case 'MG_DELETE_SECRET': {
      if (!PROVIDER_IDS.has(msg.provider)) return { ok: false, error: 'unknown-provider' };
      await Vault.deleteSecret(msg.provider);
      return { ok: true, vault: await Vault.status() };
    }
    case 'MG_VAULT_STATUS':
      return { ok: true, vault: await Vault.status() };
    case 'MG_VAULT_ENABLE_PASSPHRASE':
      await Vault.enablePassphrase(String(msg.passphrase || ''));
      return { ok: true, vault: await Vault.status() };
    case 'MG_VAULT_UNLOCK': {
      const ok = await Vault.unlock(String(msg.passphrase || ''));
      return { ok, error: ok ? undefined : 'wrong-passphrase', vault: await Vault.status() };
    }
    case 'MG_VAULT_LOCK':
      await Vault.lock();
      return { ok: true, vault: await Vault.status() };
    case 'MG_VAULT_DISABLE_PASSPHRASE':
      await Vault.disablePassphrase(String(msg.passphrase || ''));
      return { ok: true, vault: await Vault.status() };

    case 'MG_TEST_PROVIDER': {
      if (!PROVIDER_IDS.has(msg.provider)) return { ok: false, error: 'unknown-provider' };
      return { ok: true, result: await testProvider(msg.provider, tiDeps) };
    }

    case 'MG_HASH_LOOKUP': {
      // Dashboard "Check a file": only the SHA-256 is looked up, never the file.
      const sha = String(msg.sha256 || '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(sha)) return { ok: false, error: 'bad-hash' };
      const settings = await Store.getSettings();
      const entities = { urls: [], domains: [], ips: [], hashes: [sha] };
      const { intel, status } = await runThreatIntel({ entities, settings, deps: tiDeps });
      const prov = status.providers.find((p) => p.id === 'virusTotal-files');
      return { ok: true, result: intel?.files?.[sha] || null, status: prov ? { status: prov.status, message: prov.message } : { status: 'off', message: 'Pengecekan file lewat VirusTotal sedang nonaktif (aktifkan pengecekan eksternal, VirusTotal, dan pengecekan hash file di Pengaturan).' } };
    }

    case 'MG_CLEAR_HISTORY':
      await Store.clearHistory();
      return { ok: true };
    case 'MG_RESET_STATS':
      await Store.resetStats();
      return { ok: true };
    case 'MG_CLEAR_TI_CACHE':
      await Store.clearTiCache();
      return { ok: true };
    case 'MG_EXPORT':
      return { ok: true, data: await Store.exportHistory() };
    case 'MG_RESET_ALL':
      await Vault.wipe();
      await iocStore.clearAll().catch(() => {});
      await Store.clearAllData();
      await Store.resetSettings();
      return { ok: true };

    default:
      return { ok: false, error: 'unknown-type' };
  }
}

function deny() {
  return { ok: false, error: 'forbidden' };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  route(msg, sender)
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: String(err?.message || 'internal-error').slice(0, 200) }));
  return true; // async response
});

/* Clear a tab's badge when it leaves a supported webmail site. */
chrome.tabs.onUpdated.addListener(async (tabId, info) => {
  if (!info.url) return;
  if (isKnownMailUrl(info.url)) return;
  const { customSites } = await Store.getSettings();
  if (!isCustomMailUrl(info.url, customSites)) clearBadge(tabId);
});

chrome.runtime.onStartup?.addListener(() => { syncSites().catch(() => {}); });
