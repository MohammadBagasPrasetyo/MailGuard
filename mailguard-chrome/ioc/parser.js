/**
 * Threat-list importer: .txt, .csv/.tsv and .xlsx -> validated indicators.
 *
 * The file is treated as untrusted DATA: no formula evaluation, no network,
 * strict validation, hard size limits. Supported indicator types:
 *   domains, URLs, IPv4 addresses, SHA-256 and SHA-1 file hashes
 * (MD5 is recognised but skipped: browsers cannot compute it natively, so it
 * could never be matched against a real attachment).
 *
 * Safety rails (to protect the user from a bad list):
 *   - a domain indicator that is a major platform, mail provider, bulk-mail
 *     service or a known brand's own domain is rejected (it would flag
 *     legitimate mail); such hosts can only be listed at URL level;
 *   - public suffixes, private/reserved IPs and file names ("report.pdf")
 *     are rejected.
 */

import { FREEMAIL_DOMAINS, ESP_DOMAINS } from '../analyzer/data/lists.js';
import { findOwnerBrand } from '../analyzer/lookalike.js';
import { getRegistrableDomain, isIPv4, MULTI_PART_SUFFIXES } from '../analyzer/domain-utils.js';
import { urlKey } from '../analyzer/ioc-matcher.js';
import { readXlsx, isZip, XlsxError } from './xlsx-reader.js';

export const LIMITS = Object.freeze({ maxFileBytes: 25 * 1024 * 1024, maxEntriesPerImport: 250_000, maxTotalEntries: 500_000 });

/** Domains that must never be listed at domain level (they carry legitimate mail and links). */
const CORE_INFRA = new Set([
  'google.com', 'googleusercontent.com', 'gstatic.com', 'googleapis.com', 'googlemail.com', 'microsoft.com', 'microsoftonline.com',
  'live.com', 'office.com', 'office365.com', 'windows.net', 'azure.com', 'amazonaws.com', 'amazon.com', 'cloudfront.net',
  'cloudflare.com', 'apple.com', 'icloud.com', 'github.com', 'githubusercontent.com', 'dropbox.com', 'linkedin.com',
  'facebook.com', 'twitter.com', 'x.com', 'youtube.com', 'whatsapp.com', 'zoom.us', 'wikipedia.org', 'mozilla.org', 'adobe.com',
  'slack.com', 'atlassian.com', 'salesforce.com',
]);

const FILE_EXT_TLDS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'rtf', 'png', 'jpg', 'jpeg', 'gif', 'bmp', 'svg', 'exe', 'dll',
  'js', 'jse', 'vbs', 'bat', 'cmd', 'ps1', 'msi', 'jar', 'html', 'htm', 'php', 'asp', 'aspx', 'json', 'xml', 'log', 'tmp', 'bak',
  'sh', 'py', 'rb', 'css', 'ico', 'eml', 'msg', 'iso', 'img', 'dat', 'bin', 'lnk', 'scr', 'docm', 'xlsm', 'pptm',
]);

const IOC_COLUMNS = new Set([
  'url', 'urls', 'link', 'links', 'domain', 'domains', 'host', 'hostname', 'fqdn', 'ip', 'ips', 'ip_address', 'ipaddress', 'address',
  'indicator', 'indicators', 'ioc', 'iocs', 'value', 'hash', 'hashes', 'sha256', 'sha-256', 'sha256_hash', 'sha1', 'sha-1', 'sha1_hash',
  'md5', 'md5_hash', 'file_hash', 'phish_url', 'malicious_url', 'dst_ip', 'c2', 'observable',
]);
const OTHER_COLUMNS = new Set([
  'id', 'dateadded', 'date_added', 'url_status', 'last_online', 'threat', 'tags', 'urlhaus_link', 'reporter', 'phish_id', 'phish_detail_url',
  'submission_time', 'verified', 'verification_time', 'online', 'target', 'date', 'type', 'source', 'first_seen', 'last_seen', 'port',
  'note', 'status', 'country', 'asn', 'confidence', 'description', 'category', 'comment', 'comments', 'notes', 'reference', 'references', 'name',
  'first_seen_utc', 'last_online', 'file_type', 'file_name', 'signature', 'malware', 'as_number', 'as_name', 'hostname_status',
]);

/* ------------------------------ token classification ------------------------------ */

function isPublicIPv4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 192 && b === 0 && p[2] === 2) return false;
  if (a === 198 && b === 51 && p[2] === 100) return false;
  if (a === 203 && b === 0 && p[2] === 113) return false;
  return true;
}

const refang = (s) => s
  .replace(/^hxxp/i, 'http')
  .replace(/\[:\]|\(:\)/g, ':')
  .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
  .replace(/\[\/\]/g, '/')
  .replace(/\[@\]|\[at\]/gi, '@');

export function isProtectedDomain(host) {
  const reg = getRegistrableDomain(host);
  return FREEMAIL_DOMAINS.has(reg) || ESP_DOMAINS.has(reg) || CORE_INFRA.has(reg) || !!findOwnerBrand(host);
}

function toAsciiHost(s) {
  if (!/[^\x00-\x7f]/.test(s)) return s;
  try { return new URL(`http://${s}`).hostname; } catch { return s; }
}

/**
 * @returns {{type:'domain'|'url'|'ip'|'sha256'|'sha1', value:string}|{skip:string}}
 *   skip = reason (invalid | md5-unsupported | private-ip | protected-domain | public-suffix | file-name | ipv6-unsupported | too-long)
 */
export function classifyToken(raw) {
  let s = String(raw ?? '').trim();
  if (!s) return { skip: 'empty' };
  if (s.length > 2048) return { skip: 'too-long' };
  s = s.replace(/^["'<(\[]+|["'>)\],;]+$/g, '').trim();
  s = refang(s);
  if (!s || /\s/.test(s)) return { skip: 'invalid' };

  if (/^[a-f0-9]{64}$/i.test(s)) return { type: 'sha256', value: s.toLowerCase() };
  if (/^[a-f0-9]{40}$/i.test(s)) return { type: 'sha1', value: s.toLowerCase() };
  if (/^[a-f0-9]{32}$/i.test(s)) return { skip: 'md5-unsupported' };

  // ip or ip:port
  const ipm = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?$/.exec(s);
  if (ipm) return isPublicIPv4(ipm[1]) ? { type: 'ip', value: ipm[1] } : { skip: 'private-ip' };

  if (/^(?:https?|ftp):\/\//i.test(s)) {
    const k = urlKey(s);
    if (!k) return { skip: 'invalid' };
    const hostname = k.host.replace(/:\d+$/, '');
    if (hostname.startsWith('[')) return { skip: 'ipv6-unsupported' };
    if (isIPv4(hostname)) {
      if (!isPublicIPv4(hostname)) return { skip: 'private-ip' };
      return k.root ? { type: 'ip', value: hostname } : { type: 'url', value: k.key };
    }
    // a bare site root names the whole host; keep it exact if the host belongs to a protected platform
    if (k.root && !isProtectedDomain(hostname) && !MULTI_PART_SUFFIXES.has(hostname)) return { type: 'domain', value: hostname };
    return { type: 'url', value: k.key };
  }

  // domain
  let d = toAsciiHost(s.toLowerCase()).replace(/^\*\./, '').replace(/^\.+/, '').replace(/\.+$/, '').replace(/:\d+$/, '');
  if (d.includes('/') || d.includes('@') || d.includes('?')) return { skip: 'invalid' };
  const labels = d.split('.');
  if (labels.length < 2 || d.length > 253) return { skip: 'invalid' };
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return { skip: 'invalid' };
  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$/.test(tld)) return { skip: 'invalid' };
  if (FILE_EXT_TLDS.has(tld)) return { skip: 'file-name' };
  if (MULTI_PART_SUFFIXES.has(d)) return { skip: 'public-suffix' };
  if (isProtectedDomain(d)) return { skip: 'protected-domain' };
  return { type: 'domain', value: d };
}

/* ------------------------------ tabular handling ------------------------------ */

function parseCsvRows(text, delim) {
  const rows = [];
  let row = [];
  let cell = '';
  let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c;
    } else if (c === '"' && cell === '') q = true;
    else if (c === delim) { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell); cell = '';
      if (row.length > 1 || row[0] !== '') rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.length > 1 || row[0] !== '') rows.push(row);
  return rows;
}

function detectDelimiter(lines) {
  let best = ',';
  let bestScore = 0;
  for (const d of [',', ';', '\t', '|']) {
    const counts = lines.slice(0, 8).map((l) => l.split(d).length - 1);
    const min = Math.min(...counts);
    if (min > bestScore) { bestScore = min; best = d; }
  }
  return best;
}

const normName = (s) => String(s ?? '').trim().replace(/^#+\s*/, '').toLowerCase().replace(/[\s-]+/g, '_');
const looksLikeHeader = (cells) => {
  const names = cells.map(normName).filter(Boolean);
  if (!names.length) return false;
  const known = (n) => IOC_COLUMNS.has(n) || OTHER_COLUMNS.has(n);
  // a header names columns we know; a single unknown word is data, not a header
  if (names.some((n) => IOC_COLUMNS.has(n))) return names.every((n) => known(n) || /^[a-z_]+$/.test(n));
  return names.length >= 2 && names.every(known);
};

/** rows -> tokens, honouring a header row so unrelated columns (e.g. "urlhaus_link") are not imported. */
function tokensFromRows(rows, headerFromComment, warnings) {
  let cols = null;
  let start = 0;
  const first = rows[0];
  if (first && looksLikeHeader(first)) {
    cols = first.map((c, i) => (IOC_COLUMNS.has(normName(c)) ? i : -1)).filter((i) => i >= 0);
    start = 1;
  } else if (headerFromComment && looksLikeHeader(headerFromComment)) {
    cols = headerFromComment.map((c, i) => (IOC_COLUMNS.has(normName(c)) ? i : -1)).filter((i) => i >= 0);
  }
  if (cols && !cols.length) { warnings.push('no-ioc-column'); return []; }
  const out = [];
  for (let r = start; r < rows.length; r++) {
    const row = rows[r];
    if (cols) for (const i of cols) { if (row[i]) out.push(row[i]); } else for (const c of row) { if (c) out.push(c); }
  }
  return out;
}

function decodeText(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le').decode(bytes);
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes);
  return new TextDecoder('utf-8').decode(bytes);
}

/** Split plain text into tokens (txt) or rows (csv/tsv); comments (# or //) are skipped. */
function textTokens(text, kind, warnings) {
  const lines = text.split(/\r\n|\n|\r/);
  const comments = [];
  const data = [];
  for (const l of lines) {
    const t = l.trim();
    if (!t) continue;
    if (t.startsWith('#') || t.startsWith('//')) comments.push(t); else data.push(l);
  }
  if (kind === 'csv') {
    const delim = detectDelimiter(data);
    const rows = parseCsvRows(data.join('\n'), delim);
    const headerComment = comments.length ? parseCsvRows(comments[comments.length - 1].replace(/^#+\s*/, ''), delim)[0] : null;
    return tokensFromRows(rows, headerComment, warnings);
  }
  const out = [];
  for (const l of data) for (const tok of l.split(/[\s,;|]+/)) if (tok) out.push(tok);
  return out;
}

/* ------------------------------ public API ------------------------------ */

const kindOf = (name) => (/\.(?:csv|tsv)$/i.test(name || '') ? 'csv' : 'txt');

/**
 * @param {Uint8Array} bytes
 * @param {string} fileName used only to choose txt/csv handling
 */
export async function parseIocBytes(bytes, fileName = '') {
  if (bytes.length > LIMITS.maxFileBytes) throw new XlsxError('file-too-large', `file melebihi ${LIMITS.maxFileBytes / 1048576} MB`);
  const warnings = [];
  let tokens;
  let format;
  if (isZip(bytes)) {
    format = 'xlsx';
    const sheets = await readXlsx(bytes);
    tokens = [];
    for (const sh of sheets) tokens.push(...tokensFromRows(sh.rows.filter((r) => r.some((c) => c !== '')), null, warnings));
  } else {
    format = kindOf(fileName);
    tokens = textTokens(decodeText(bytes), format, warnings);
  }
  return classifyTokens(tokens, { format, warnings });
}

export function classifyTokens(tokens, { format = 'txt', warnings = [] } = {}) {
  const sets = { domains: new Set(), urls: new Set(), ips: new Set(), sha256: new Set(), sha1: new Set() };
  const keyOf = { domain: 'domains', url: 'urls', ip: 'ips', sha256: 'sha256', sha1: 'sha1' };
  const stats = {
    format, tokens: tokens.length, accepted: 0, duplicates: 0, invalid: 0, rejected: {}, truncated: false,
    byType: { domains: 0, urls: 0, ips: 0, sha256: 0, sha1: 0 }, invalidSamples: [], warnings,
  };
  let total = 0;
  for (const t of tokens) {
    const r = classifyToken(t);
    if (r.skip) {
      if (r.skip === 'empty') continue;
      if (r.skip === 'invalid') {
        stats.invalid++;
        if (stats.invalidSamples.length < 8) stats.invalidSamples.push(String(t).slice(0, 80));
      } else stats.rejected[r.skip] = (stats.rejected[r.skip] || 0) + 1;
      continue;
    }
    const set = sets[keyOf[r.type]];
    if (set.has(r.value)) { stats.duplicates++; continue; }
    if (total >= LIMITS.maxEntriesPerImport) { stats.truncated = true; break; }
    set.add(r.value);
    stats.byType[keyOf[r.type]]++;
    total++;
  }
  stats.accepted = total;
  const entries = {};
  for (const [k, v] of Object.entries(sets)) entries[k] = [...v];
  return { entries, stats };
}

/** Browser convenience: parse a File chosen in an <input type="file">. */
export async function parseIocFile(file) {
  if (file.size > LIMITS.maxFileBytes) throw new XlsxError('file-too-large', `file melebihi ${LIMITS.maxFileBytes / 1048576} MB`);
  return parseIocBytes(new Uint8Array(await file.arrayBuffer()), file.name);
}

export const countEntries = (e) => (e.domains?.length || 0) + (e.urls?.length || 0) + (e.ips?.length || 0) + (e.sha256?.length || 0) + (e.sha1?.length || 0);
