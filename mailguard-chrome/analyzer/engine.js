/**
 * MailGuard analysis pipeline.
 *
 *   payload (from Gmail DOM / pasted EML)
 *     -> normalise & bound
 *     -> header analysis (authoritative From / Reply-To / Return-Path + SPF/DKIM/DMARC/ARC)
 *     -> sender, content, URL, attachment analysis
 *     -> (optional) threat-intelligence indicators
 *     -> risk engine -> structured report
 *
 * The engine is a pure function of its inputs: no DOM, no network, no storage.
 * That is what makes offline mode, unit tests and the service worker share
 * exactly the same detection logic.
 */

import { ENGINE_VERSION, INDICATORS, resolveWeights, classify } from './config.js';
import { analyzeHeaders } from './header-analyzer.js';
import { analyzeSender } from './sender-analyzer.js';
import { analyzeContent } from './content-analyzer.js';
import { analyzeUrls } from './url-analyzer.js';
import { analyzeAttachments } from './attachment-analyzer.js';
import { analyzeIntel } from './intel-analyzer.js';
import { computeRisk, explainRisk, buildRecommendations } from './risk-engine.js';
import { safeText, stripInvisible, defangUrl } from './sanitize.js';
import { emailDomain, isValidEmail } from './mime-utils.js';
import { getRegistrableDomain, isIPv4, isPrivateIPv4 } from './domain-utils.js';

const MAX_TEXT = 100000;

function num(n, max = 1e6) {
  const v = Number(n);
  return Number.isFinite(v) && v > 0 ? Math.min(v, max) : 0;
}

/** Bound and sanitise untrusted input. Never throws. */
export function normalizeEmailInput(input = {}) {
  const rawText = String(input.text ?? '').slice(0, MAX_TEXT);
  const flags = input.htmlFlags && typeof input.htmlFlags === 'object' ? input.htmlFlags : null;
  const cleanFlags = flags && {
    iframes: num(flags.iframes), scripts: num(flags.scripts), objects: num(flags.objects),
    eventHandlers: num(flags.eventHandlers), svgScripts: num(flags.svgScripts),
    metaRefresh: flags.metaRefresh ? String(flags.metaRefresh).slice(0, 2048) : null,
    baseHref: flags.baseHref ? String(flags.baseHref).slice(0, 2048) : null,
    imageOnly: !!flags.imageOnly, imageCount: num(flags.imageCount), visibleTextLength: num(flags.visibleTextLength),
    trackingPixels: num(flags.trackingPixels), looseSecretInputs: num(flags.looseSecretInputs),
    hiddenText: (Array.isArray(flags.hiddenText) ? flags.hiddenText : []).slice(0, 20).map((h) => ({
      reason: safeText(h?.reason, 60), text: stripInvisible(String(h?.text ?? '')).slice(0, 400),
    })),
    forms: (Array.isArray(flags.forms) ? flags.forms : []).slice(0, 10).map((f) => ({
      action: String(f?.action ?? '').slice(0, 2048), method: safeText(f?.method || 'GET', 10).toUpperCase(),
      hasPassword: !!f?.hasPassword, external: !!f?.external,
      sensitiveFields: (Array.isArray(f?.sensitiveFields) ? f.sensitiveFields : []).slice(0, 8).map((s) => safeText(s, 40)),
    })),
  };
  return {
    source: safeText(input.source || 'unknown', 30),
    messageKey: input.messageKey ? safeText(input.messageKey, 200) : null,
    from: {
      name: safeText(input.from?.name ?? '', 200),
      email: String(input.from?.email ?? '').trim().toLowerCase().slice(0, 254),
    },
    replyTo: (Array.isArray(input.replyTo) ? input.replyTo : []).slice(0, 5).map((r) => ({
      name: safeText(r?.name ?? '', 200), email: String(r?.email ?? '').trim().toLowerCase().slice(0, 254),
    })),
    returnPath: input.returnPath ? String(input.returnPath).trim().toLowerCase().slice(0, 254) : null,
    subject: safeText(input.subject ?? '', 300),
    date: safeText(input.date ?? '', 80),
    text: stripInvisible(rawText),
    meta: {
      zeroWidth: (rawText.match(/[​-‍⁠﻿]/g) || []).length,
      bidi: (rawText.match(/[‪-‮⁦-⁩]/g) || []).length,
    },
    links: (Array.isArray(input.links) ? input.links : []).slice(0, 400).map((l) => ({
      href: stripInvisible(String(l?.href ?? '')).slice(0, 2048),
      text: safeText(l?.text ?? '', 300), hidden: !!l?.hidden, wrapped: !!l?.wrapped,
    })),
    htmlFlags: cleanFlags,
    attachments: (Array.isArray(input.attachments) ? input.attachments : []).slice(0, 100).map((a) => ({
      name: String(a?.name ?? '').slice(0, 260), mime: String(a?.mime ?? '').slice(0, 120), size: num(a?.size, 1e12) || null,
      sha256: /^[a-f0-9]{64}$/i.test(String(a?.sha256 ?? '')) ? String(a.sha256).toLowerCase() : null,
      sha1: /^[a-f0-9]{40}$/i.test(String(a?.sha1 ?? '')) ? String(a.sha1).toLowerCase() : null,
      hashStatus: ['computed', 'too-large', 'unavailable', 'failed'].includes(a?.hashStatus) ? a.hashStatus : null,
    })),
    rawHeaders: typeof input.rawHeaders === 'string' && input.rawHeaders.length > 20 ? input.rawHeaders.slice(0, 200000) : null,
  };
}

function urlPoints(flags, weights) {
  let survival = 1;
  for (const f of flags) {
    const w = weights[f.id] ?? INDICATORS[f.id]?.weight ?? 0;
    survival *= 1 - Math.min(0.97, (w * f.conf) / 100);
  }
  return 100 * (1 - survival);
}

function urlRisk(flags, weights) {
  const pts = urlPoints(flags, weights);
  return pts >= 40 ? 'high' : pts >= 15 ? 'medium' : 'low';
}

/**
 * Short, non-reversible key that lets the content script find the anchor for a
 * report URL without the report carrying the raw link (FNV-1a 32-bit).
 * content/highlighter.js has the identical function.
 */
export function highlightKey(href) {
  let h = 0x811c9dc5;
  const s = String(href || '').toLowerCase();
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
}

/**
 * @param {object} input raw payload
 * @param {{
 *   weights?:object, sensitivity?:string, disabledIndicators?:string[],
 *   trustedDomains?:string[], protectedDomains?:string[], blocklist?:string[],
 *   intel?:object|null, intelStatus?:object|null
 * }} ctx
 */
export function analyzeEmail(input, ctx = {}) {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const email = normalizeEmailInput(input);
  const weights = resolveWeights(ctx.weights);

  /* ---- headers (authoritative for From / Reply-To / Return-Path when present) ---- */
  const hdr = analyzeHeaders(email.rawHeaders);
  if (hdr.available) {
    if (hdr.from?.email || hdr.from?.name) {
      email.from = { name: safeText(hdr.from.name || email.from.name, 200), email: hdr.from.email || email.from.email };
    }
    if (hdr.replyTo?.length) email.replyTo = hdr.replyTo.slice(0, 5).map((r) => ({ name: safeText(r.name, 200), email: r.email || r.raw || '' }));
    if (hdr.returnPath) email.returnPath = hdr.returnPath;
  }

  const lists = {
    trustedDomains: ctx.trustedDomains || [],
    protectedDomains: ctx.protectedDomains || [],
    blocklist: ctx.blocklist || [],
    ioc: ctx.ioc || null,
  };

  const sender = analyzeSender(email, lists);
  const senderCtx = { ...lists, senderHost: sender.info.host, senderOwnerId: sender.info.owner };
  const content = analyzeContent(email, senderCtx);
  const urls = analyzeUrls(email, senderCtx);
  const atts = analyzeAttachments(email.attachments, { ioc: ctx.ioc || null });
  const intel = analyzeIntel(ctx.intel || null);

  // Destination VirusTotal's crawler reached (consented lookups only): check it against imported lists too.
  const iocFinal = [];
  for (const [href, r] of Object.entries(ctx.intel?.urls || {})) {
    const fin = r.virusTotal?.finalUrl;
    const m = fin && ctx.ioc && (ctx.ioc.matchUrl(fin) || ctx.ioc.matchDomain(hostOf(fin)) || ctx.ioc.matchIp(hostOf(fin)));
    if (m) iocFinal.push(`tujuan pengalihan ${defangUrl(fin, 90)} tercantum di daftar ancaman "${safeText(m.list, 60)}" (dicapai dari ${defangUrl(href, 60)})`);
  }
  const urlInds = [...urls.indicators];
  if (iocFinal.length) {
    const ex = urlInds.find((x) => x.id === 'url.ioc-match');
    if (ex) ex.evidence = [...ex.evidence, ...iocFinal].slice(0, 5);
    else urlInds.push({ id: 'url.ioc-match', confidence: 0.95, evidence: iocFinal.slice(0, 5) });
  }

  const indicators = [
    ...sender.indicators, ...hdr.indicators, ...content.indicators,
    ...urlInds, ...atts.indicators, ...intel.indicators,
  ];
  const risk = computeRisk(indicators, { weights, sensitivity: ctx.sensitivity, disabled: ctx.disabledIndicators });

  const auth = hdr.authentication;
  const authPassed = !!(auth.spf?.result === 'pass' || auth.dmarc?.result === 'pass' || auth.dkim?.some((d) => d.result === 'pass'));
  const intelUsed = !!ctx.intelStatus?.used;

  const urlList = urls.urls.map((u) => {
    const i = ctx.intel?.urls?.[u.rawHref] || null;
    return {
      display: u.display, host: u.host, reg: u.reg, rawHref: u.rawHref, kinds: u.kinds, text: u.text,
      flags: u.flags, risk: urlRisk(u.flags, weights),
      // same 20/40/70 thresholds as the email score, applied to this link alone
      level: classify(urlPoints(u.flags, weights)).key.toLowerCase(),
      hlKey: highlightKey(u.rawHref),
      traceable: /^https?:\/\//i.test(u.rawHref || ''),
      chain: u.chain || null,
      redirect: vtRedirect(i?.virusTotal),
      intel: i && {
        safeBrowsing: i.safeBrowsing ? (i.safeBrowsing.matched ? 'match' : 'clean') : null,
        virusTotal: i.virusTotal ? (i.virusTotal.notFound ? 'unknown' : `${i.virusTotal.malicious}/${i.virusTotal.total}`) : null,
        urlhaus: i.urlhaus ? (i.urlhaus.listed ? i.urlhaus.status || 'listed' : 'clean') : null,
        phishtank: i.phishtank ? (i.phishtank.listed ? (i.phishtank.verified ? 'verified' : 'unverified') : 'clean') : null,
      },
    };
  });
  const rank = { high: 0, medium: 1, low: 2 };
  urlList.sort((a, b) => rank[a.risk] - rank[b.risk]);

  const sd = emailDomain(email.from.email);
  const durationMs = Math.round(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0) * 10) / 10;

  return {
    version: 1,
    engineVersion: ENGINE_VERSION,
    id: typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2),
    createdAt: Date.now(),
    source: email.source,
    messageKey: email.messageKey,
    email: {
      senderName: email.from.name,
      senderEmail: email.from.email,
      senderDomain: sd ? getRegistrableDomain(sd) : '',
      subject: email.subject,
      date: email.date,
      replyTo: email.replyTo.map((r) => r.email).filter(Boolean).slice(0, 3),
      returnPath: email.returnPath || '',
    },
    risk: { score: risk.score, level: risk.level, label: risk.label },
    findings: risk.findings,
    notes: risk.notes,
    authentication: auth,
    received: hdr.received && { hops: hdr.received.hops, originIp: hdr.received.originIp, anomalies: hdr.received.anomalies },
    urls: urlList,
    attachments: atts.attachments,
    recommendations: buildRecommendations(risk),
    explanation: explainRisk(risk, { authPassed, headersAvailable: auth.available, intelUsed }),
    coverage: {
      headers: auth.available,
      links: urlList.length,
      attachments: atts.attachments.length,
      textChars: email.text.length,
      htmlStructure: !!email.htmlFlags,
      intel: intelUsed,
    },
    ioc: { entries: ctx.ioc?.size || 0, lists: ctx.ioc?.stats?.lists || 0 },
    intel: ctx.intelStatus || { used: false, providers: [] },
    settings: { sensitivity: ctx.sensitivity || 'balanced' },
    durationMs,
  };
}

/**
 * Entities worth an external reputation lookup, most suspicious first.
 * Only URLs / domains / IPs - never email content.
 */
export function collectEntities(report, { maxUrls = 10 } = {}) {
  const rank = { high: 0, medium: 1, low: 2 };
  const urls = [...report.urls]
    .filter((u) => u.reg)
    .sort((a, b) => rank[a.risk] - rank[b.risk])
    .slice(0, maxUrls)
    .map((u) => ({ href: u.rawHref, host: u.rawHref ? safeHost(u.rawHref) : '', reg: u.reg, risk: u.risk }));
  const domains = [...new Set([report.email.senderDomain, ...urls.map((u) => u.reg)].filter(Boolean))];
  const ips = [];
  if (report.received?.originIp && !(isIPv4(report.received.originIp) && isPrivateIPv4(report.received.originIp))) ips.push(report.received.originIp);
  for (const u of urls) if (isIPv4(u.host) && !isPrivateIPv4(u.host)) ips.push(u.host);
  const hashes = [...new Set((report.attachments || []).map((a) => a.sha256).filter((h) => /^[0-9a-f]{64}$/.test(h || '')))].slice(0, 4);
  return { urls, domains, ips: [...new Set(ips)], hashes };
}

function hostOf(href) {
  try { return new URL(href).hostname; } catch { return ''; }
}

/** Redirect info from the VirusTotal URL report (defanged, display only). */
function vtRedirect(vt) {
  if (!vt?.finalUrl && !(vt?.chain?.length > 1)) return null;
  const hops = (vt.chain || []).slice(0, 6).map((x) => defangUrl(x, 120));
  return { final: vt.finalUrl ? defangUrl(vt.finalUrl, 140) : null, hops, source: 'VirusTotal' };
}

function safeHost(href) {
  try { return new URL(href).hostname; } catch { return ''; }
}

export { isValidEmail };
