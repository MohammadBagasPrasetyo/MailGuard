/**
 * Attachment analysis - METADATA ONLY.
 *
 * Inputs are file names, declared MIME types and sizes taken from the email
 * (Gmail DOM or MIME headers). Attachments are never downloaded, opened,
 * previewed or executed by MailGuard.
 */

import {
  EXECUTABLE_EXT, MACRO_EXT, LEGACY_OFFICE_EXT, ARCHIVE_EXT, CONTAINER_EXT, HTML_EXT, DOCLIKE_EXT,
  DANGEROUS_MIME, mimeCategory, extCategory,
} from './data/file-types.js';
import { hasBidiControls } from './sanitize.js';
import { safeText } from './sanitize.js';

const DOC_CATEGORIES = new Set(['pdf', 'image', 'text', 'office']);

/** Make bidi / control characters visible in the UI instead of acting on it. */
function visibleName(name) {
  return safeText(
    String(name ?? '')
      .replace(/[‪-‮⁦-⁩]/g, (c) => `‹U+${c.codePointAt(0).toString(16).toUpperCase()}›`)
      .replace(/​|‌|‍|﻿/g, '‹ZW›'),
    120,
  );
}

function splitName(name) {
  // Windows ignores trailing dots and spaces, so the "real" extension is computed after trimming them
  const cleaned = String(name ?? '').replace(/[‪-‮⁦-⁩​-‍﻿]/g, '').replace(/[\s.]+$/, '');
  const lower = cleaned.toLowerCase();
  const parts = lower.split('.');
  const ext = parts.length > 1 ? parts[parts.length - 1].trim() : '';
  return { lower, parts: parts.map((p) => p.trim()), ext };
}

/**
 * @param {{name:string, mime?:string, size?:number}[]} attachments
 */
export function analyzeAttachments(attachments = [], ctx = {}) {
  const indicators = [];
  const records = [];
  const byId = new Map();

  const add = (id, confidence, evidence) => {
    const cur = byId.get(id);
    if (cur) {
      cur.confidence = Math.max(cur.confidence, confidence);
      cur.evidence.push(evidence);
    } else {
      const ind = { id, confidence, evidence: [evidence] };
      byId.set(id, ind);
      indicators.push(ind);
    }
  };

  for (const att of (attachments || []).slice(0, 100)) {
    const rawName = String(att?.name ?? '');
    const mime = String(att?.mime ?? '').toLowerCase().split(';')[0].trim();
    const { lower, parts, ext } = splitName(rawName);
    const shown = visibleName(rawName);
    const rec = { name: shown, ext, mime: safeText(mime, 80), size: Number.isFinite(att?.size) ? att.size : null, kind: 'other', flags: [] };
    const flag = (id, conf, text) => { rec.flags.push(id); add(id, conf, `${shown}: ${text}`); };

    /* ---- file hash (computed elsewhere, in memory, from the attachment bytes) ---- */
    if (att?.sha256) rec.sha256 = att.sha256;
    if (att?.sha1) rec.sha1 = att.sha1;
    if (att?.hashStatus) rec.hashStatus = att.hashStatus;
    const hashHit = (att?.sha256 || att?.sha1) && ctx.ioc?.matchHash({ sha256: att.sha256, sha1: att.sha1 });
    if (hashHit) flag('attachment.hash-match', 1, `${hashHit.type.toUpperCase()} ${hashHit.entry.slice(0, 16)}… tercantum di daftar ancaman "${safeText(hashHit.list, 60)}"`);

    /* ---- obfuscated name: RLO, long space runs, trailing dots ---- */
    if (hasBidiControls(rawName)) flag('attachment.obfuscated-name', 1, 'memuat karakter kontrol arah tulisan (kanan-ke-kiri) yang menyamarkan ekstensi aslinya');
    else if (/\s{5,}\.[a-z0-9]{1,8}$/i.test(rawName) || /\.[a-z0-9]{2,5}\s{3,}\.[a-z0-9]{1,8}$/i.test(rawName)) flag('attachment.obfuscated-name', 0.9, 'deretan spasi panjang menyembunyikan ekstensi aslinya dari pandangan');
    else if (/[. ]+$/.test(rawName) && ext) flag('attachment.obfuscated-name', 0.6, 'diakhiri titik atau spasi (diabaikan Windows, dipakai untuk menyamarkan ekstensi)');
    else if (/\.{3,}/.test(rawName)) flag('attachment.obfuscated-name', 0.5, 'memuat titik berulang');

    /* ---- classify by extension ---- */
    const execConf = EXECUTABLE_EXT.get(ext);
    if (execConf) {
      rec.kind = 'executable';
      flag('attachment.executable', execConf, `file ".${ext}" dapat menjalankan program di komputer Anda`);
    } else if (MACRO_EXT.has(ext)) {
      rec.kind = 'macro-document';
      flag('attachment.macro-document', 0.95, `".${ext}" adalah format Office yang mendukung makro`);
    } else if (CONTAINER_EXT.has(ext)) {
      rec.kind = 'disk-image';
      flag('attachment.container-image', 0.9, `".${ext}" adalah citra disk (disk image)`);
    } else if (ARCHIVE_EXT.has(ext)) {
      rec.kind = 'archive';
      flag('attachment.archive', 0.6, `arsip ".${ext}": isinya tidak dapat diperiksa tanpa membukanya`);
    } else if (HTML_EXT.has(ext)) {
      rec.kind = 'html';
      flag('attachment.html-file', ext.startsWith('svg') ? 0.8 : 0.85, `file ".${ext}" dapat menampilkan halaman palsu atau menjalankan skrip`);
    } else if (LEGACY_OFFICE_EXT.has(ext)) {
      rec.kind = 'legacy-office';
      flag('attachment.legacy-office', 0.5, `".${ext}" adalah format Office lama yang dapat memuat makro`);
    } else if (['pdf', 'docx', 'xlsx', 'pptx', 'txt', 'csv', 'rtf'].includes(ext)) {
      rec.kind = 'document';
    } else if (['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp'].includes(ext)) {
      rec.kind = 'image';
    } else if (!ext && rawName && rawName !== '(tanpa nama)') {
      rec.kind = 'no-extension';
    }

    /* ---- double extension ---- */
    if (parts.length >= 3) {
      const last = parts[parts.length - 1];
      const prev = parts[parts.length - 2];
      const lastDanger = EXECUTABLE_EXT.has(last) || MACRO_EXT.has(last);
      const lastRisky = lastDanger || ARCHIVE_EXT.has(last) || CONTAINER_EXT.has(last) || HTML_EXT.has(last);
      if (DOCLIKE_EXT.has(prev) || LEGACY_OFFICE_EXT.has(prev)) {
        if (lastDanger) flag('attachment.double-extension', 1, `tampak seperti ".${prev}", tetapi sebenarnya ".${last}"`);
        else if (lastRisky && last !== prev) flag('attachment.double-extension', 0.85, `tampak seperti ".${prev}", tetapi sebenarnya ".${last}"`);
      }
    }

    /* ---- MIME checks ---- */
    if (mime) {
      const mCat = mimeCategory(mime);
      const eCat = extCategory(ext);
      if (DANGEROUS_MIME.has(mime) && !execConf) {
        flag('attachment.dangerous-mime', 0.85, `jenis yang dinyatakan "${safeText(mime, 60)}" biasa dipakai untuk program atau skrip`);
      }
      if (mCat !== 'generic' && eCat && mCat !== eCat && mCat !== 'other') {
        const docExtButCodeMime = DOC_CATEGORIES.has(eCat) && ['executable', 'archive', 'html'].includes(mCat);
        const execExtButDocMime = eCat === 'executable' && DOC_CATEGORIES.has(mCat);
        const archiveButDoc = eCat === 'archive' && DOC_CATEGORIES.has(mCat) && mCat !== 'office';
        if (docExtButCodeMime || execExtButDocMime || archiveButDoc) {
          flag('attachment.mime-mismatch', 0.8, `ekstensi ".${ext}" tidak cocok dengan jenis yang dinyatakan "${safeText(mime, 60)}"`);
        }
      }
    }

    if (!rec.flags.length && rec.kind === 'other' && ext) rec.note = `".${ext}" bukan jenis file berisiko tinggi yang dikenali`;
    records.push(rec);
  }

  return { indicators, attachments: records };
}
