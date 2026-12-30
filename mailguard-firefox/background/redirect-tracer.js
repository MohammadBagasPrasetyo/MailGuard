/**
 * On-demand redirect tracing (opt-in, one link per explicit user click).
 *
 * What it does: sends ONE request per link (HEAD, falling back to GET with the
 * body cancelled immediately) with no cookies, no referrer and no credentials,
 * follows the redirects and reports every hop and the final address. The
 * response body is never read, rendered or executed; nothing is downloaded.
 *
 * Safety rails:
 *  - only http(s); localhost, internal names, private / link-local IPs and IPv6
 *    literals are refused, both for the starting URL and for every redirect hop
 *    (a hop pointing there aborts the request before it is made);
 *  - hop cap, 8 s timeout, one trace at a time;
 *  - hop-by-hop visibility needs the `webRequest` observer (read-only, not
 *    blocking). Without it the feature refuses to run, because it could not
 *    stop a redirect into the user's internal network.
 *
 * Privacy trade-off (shown to the user before enabling): the destination server
 * sees the user's IP address and that a request was made.
 */
import { normalizeHost, isIPv4, isIPv6, isPrivateIPv4 } from '../analyzer/domain-utils.js';

export const MAX_HOPS = 10;
export const TIMEOUT_MS = 8000;
const INTERNAL_SUFFIXES = ['.local', '.localhost', '.internal', '.lan', '.home', '.corp', '.intranet', '.private', '.localdomain', '.home.arpa'];

export function isTraceableUrl(href) {
  let u;
  try { u = new URL(href); } catch { return { ok: false, reason: 'invalid-url' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, reason: 'not-http' };
  if (u.username || u.password) return { ok: false, reason: 'has-credentials' };
  const host = normalizeHost(u.hostname);
  if (!host) return { ok: false, reason: 'invalid-url' };
  if (isIPv6(host)) return { ok: false, reason: 'ipv6-literal' };
  if (isIPv4(host)) return isPrivateIPv4(host) ? { ok: false, reason: 'private-address' } : { ok: true, url: u.href };
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(host.split('.').pop())) return { ok: false, reason: 'numeric-host' };
  if (!host.includes('.') || host === 'localhost' || INTERNAL_SUFFIXES.some((s) => host.endsWith(s))) return { ok: false, reason: 'internal-host' };
  return { ok: true, url: u.href };
}

/**
 * @param {{
 *   fetchImpl?: typeof fetch,
 *   observer: { available(): boolean, begin(onHop:(h:{from:string,to:string,status:number})=>void): () => void },
 *   timeoutMs?: number
 * }} deps
 */
export function createTracer({ fetchImpl = (...a) => fetch(...a), observer, timeoutMs = TIMEOUT_MS }) {
  let chain = Promise.resolve();

  async function run(href) {
    const chk = isTraceableUrl(href);
    if (!chk.ok) return { status: 'refused', reason: chk.reason, hops: [] };
    if (!observer?.available()) return { status: 'unavailable', reason: 'no-observer', hops: [] };

    const ctrl = new AbortController();
    const hops = [];
    let blocked = null;
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const stop = observer.begin((hop) => {
      hops.push(hop);
      const c = isTraceableUrl(hop.to);
      if (!c.ok) { blocked = c.reason; ctrl.abort(); }
      else if (hops.length >= MAX_HOPS) { blocked = 'too-many-redirects'; ctrl.abort(); }
    });
    const opts = (method) => ({ method, redirect: 'follow', credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store', signal: ctrl.signal });
    try {
      let resp = await fetchImpl(chk.url, opts('HEAD'));
      if (resp.status === 405 || resp.status === 501 || resp.status === 403 || resp.status === 400) {
        hops.length = 0;
        resp = await fetchImpl(chk.url, opts('GET'));
      }
      try { await resp.body?.cancel(); } catch { /* body never needed */ }
      return { status: 'ok', httpStatus: resp.status, finalUrl: resp.url || hops.at(-1)?.to || chk.url, redirected: hops.length > 0 || !!resp.redirected, hops };
    } catch (err) {
      if (blocked) return { status: 'blocked', reason: blocked, hops, lastUrl: hops.at(-1)?.to || null };
      if (ctrl.signal.aborted) return { status: 'timeout', hops, lastUrl: hops.at(-1)?.to || null };
      return { status: 'error', hops, lastUrl: hops.at(-1)?.to || null };
    } finally {
      clearTimeout(timer);
      stop();
    }
  }

  return {
    /** Serialises traces so that observed hops always belong to one request. */
    trace(href) {
      const p = chain.then(() => run(href), () => run(href));
      chain = p.catch(() => {});
      return p;
    },
  };
}

/**
 * webRequest observer (read-only). Requests made by this extension's service
 * worker have tabId -1 and an initiator equal to the extension origin.
 */
export function createWebRequestObserver(extOrigin) {
  let sink = null;
  let registered = false;
  const onRedirect = (d) => {
    if (!sink || d.tabId !== -1) return;
    // Chromium reports `initiator`; Firefox reports `originUrl` / `documentUrl`.
    const init = d.initiator || d.originUrl || d.documentUrl || '';
    if (init && !String(init).startsWith(extOrigin.replace(/\/$/, ''))) return;
    sink({ from: d.url, to: d.redirectUrl, status: d.statusCode });
  };
  return {
    /** Must be called at service-worker start (top level) and after permission grants. */
    register() {
      if (registered || !globalThis.chrome?.webRequest?.onBeforeRedirect) return false;
      chrome.webRequest.onBeforeRedirect.addListener(onRedirect, { urls: ['http://*/*', 'https://*/*'], types: ['xmlhttprequest', 'other'], tabId: -1 });
      registered = true;
      return true;
    },
    available: () => registered,
    begin(fn) { sink = fn; return () => { sink = null; }; },
  };
}
