/**
 * Minimal, dependency-free .xlsx reader (values only).
 *
 * An .xlsx file is a ZIP of XML parts. This reader extracts cell TEXT from
 * sheets and shared strings. It never evaluates formulas, macros, external
 * links or embedded objects, and it enforces hard limits so a hostile file
 * ("zip bomb") cannot exhaust memory.
 */

const MAX_ENTRIES = 5000;
const MAX_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024;
const MAX_CELLS = 2_000_000;
const SIG_EOCD = 0x06054b50;
const SIG_CD = 0x02014b50;
const SIG_LOCAL = 0x04034b50;

export class XlsxError extends Error {
  constructor(code, message) { super(message || code); this.code = code; }
}

export const isZip = (bytes) => bytes.length > 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;

function entriesOf(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 65535); i--) {
    if (dv.getUint32(i, true) === SIG_EOCD) { eocd = i; break; }
  }
  if (eocd < 0) throw new XlsxError('not-xlsx', 'direktori ZIP tidak ditemukan');
  const total = dv.getUint16(eocd + 10, true);
  const cdSize = dv.getUint32(eocd + 12, true);
  let off = dv.getUint32(eocd + 16, true);
  if (total === 0xffff || off === 0xffffffff || cdSize === 0xffffffff) throw new XlsxError('zip64', 'file ZIP64 tidak didukung');
  if (total > MAX_ENTRIES) throw new XlsxError('too-many-entries');
  const dec = new TextDecoder();
  const out = [];
  for (let n = 0; n < total; n++) {
    if (off + 46 > bytes.length || dv.getUint32(off, true) !== SIG_CD) throw new XlsxError('corrupt', 'direktori pusat rusak');
    const flags = dv.getUint16(off + 8, true);
    const method = dv.getUint16(off + 10, true);
    const compSize = dv.getUint32(off + 20, true);
    const size = dv.getUint32(off + 24, true);
    const nameLen = dv.getUint16(off + 28, true);
    const extraLen = dv.getUint16(off + 30, true);
    const commentLen = dv.getUint16(off + 32, true);
    const local = dv.getUint32(off + 42, true);
    const name = dec.decode(bytes.subarray(off + 46, off + 46 + nameLen));
    out.push({ name, flags, method, compSize, size, local });
    off += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

async function inflateRaw(data, limit) {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) { await reader.cancel(); throw new XlsxError('too-large', 'data hasil dekompresi melebihi batas keamanan'); }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}

async function readEntry(bytes, e, budget) {
  if (e.flags & 1) throw new XlsxError('encrypted', 'file Excel yang dilindungi kata sandi tidak didukung');
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (e.local + 30 > bytes.length || dv.getUint32(e.local, true) !== SIG_LOCAL) throw new XlsxError('corrupt', 'header lokal rusak');
  const start = e.local + 30 + dv.getUint16(e.local + 26, true) + dv.getUint16(e.local + 28, true);
  const raw = bytes.subarray(start, start + e.compSize);
  if (e.size > budget.left) throw new XlsxError('too-large');
  let data;
  if (e.method === 0) data = raw;
  else if (e.method === 8) data = await inflateRaw(raw, Math.min(budget.left, Math.max(e.size, 1) + 1024));
  else throw new XlsxError('unsupported', `metode kompresi ${e.method} tidak didukung`);
  budget.left -= data.length;
  return new TextDecoder('utf-8').decode(data);
}

const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const decodeXml = (s) => s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, g) => {
  if (g[0] === '#') {
    const cp = g[1].toLowerCase() === 'x' ? parseInt(g.slice(2), 16) : parseInt(g.slice(1), 10);
    return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
  }
  return ENT[g.toLowerCase()] ?? m;
});

function textOf(xml) {
  const parts = [];
  const cleaned = xml.replace(/<rPh\b[\s\S]*?<\/rPh>/g, '');
  const re = /<t\b[^>]*>([\s\S]*?)<\/t>/g;
  let m;
  while ((m = re.exec(cleaned))) parts.push(decodeXml(m[1]));
  return parts.join('');
}

function colIndex(ref) {
  const m = /^([A-Z]+)\d+$/i.exec(ref || '');
  if (!m) return -1;
  let n = 0;
  for (const ch of m[1].toUpperCase()) n = n * 26 + (ch.charCodeAt(0) - 64);
  return n - 1;
}

function parseSheet(xml, shared, cellBudget) {
  const rows = [];
  const rowRe = /<row\b[^>]*>([\s\S]*?)<\/row>/g;
  let rm;
  while ((rm = rowRe.exec(xml))) {
    const row = [];
    const cellRe = /<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g;
    let cm;
    let seq = 0;
    while ((cm = cellRe.exec(rm[1]))) {
      if (--cellBudget.left < 0) throw new XlsxError('too-many-cells');
      const attrs = cm[1] || '';
      const body = cm[2] || '';
      const ref = /\br="([^"]+)"/.exec(attrs)?.[1];
      const type = /\bt="([^"]+)"/.exec(attrs)?.[1];
      let idx = colIndex(ref);
      if (idx < 0) idx = seq;
      seq = idx + 1;
      let value = '';
      if (type === 'inlineStr') value = textOf(body);
      else {
        const v = /<v\b[^>]*>([\s\S]*?)<\/v>/.exec(body)?.[1];
        if (v !== undefined) value = type === 's' ? (shared[Number(decodeXml(v))] ?? '') : decodeXml(v);
      }
      row[idx] = value;
    }
    for (let i = 0; i < row.length; i++) if (row[i] === undefined) row[i] = '';
    rows.push(row);
  }
  return rows;
}

/**
 * @param {Uint8Array} bytes
 * @returns {Promise<{name:string, rows:string[][]}[]>}
 */
export async function readXlsx(bytes) {
  if (!isZip(bytes)) throw new XlsxError('not-xlsx', 'bukan file ZIP / xlsx');
  const entries = entriesOf(bytes);
  const budget = { left: MAX_TOTAL_UNCOMPRESSED };
  const cellBudget = { left: MAX_CELLS };

  const sst = entries.find((e) => e.name === 'xl/sharedStrings.xml');
  const shared = [];
  if (sst) {
    const xml = await readEntry(bytes, sst, budget);
    const re = /<si\b[^>]*>([\s\S]*?)<\/si>/g;
    let m;
    while ((m = re.exec(xml))) shared.push(textOf(m[1]));
  }

  const sheets = entries
    .filter((e) => /^xl\/worksheets\/[^/]+\.xml$/i.test(e.name))
    .sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
  if (!sheets.length) throw new XlsxError('no-sheets', 'lembar kerja tidak ditemukan (apakah ini file Excel?)');

  const out = [];
  for (const e of sheets) {
    const xml = await readEntry(bytes, e, budget);
    out.push({ name: e.name.replace(/^xl\/worksheets\//, '').replace(/\.xml$/i, ''), rows: parseSheet(xml, shared, cellBudget) });
  }
  return out;
}
