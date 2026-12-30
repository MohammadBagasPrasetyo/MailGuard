/**
 * File hashing (SHA-256 / SHA-1) with Web Crypto. Bytes are only ever read
 * into memory to compute a digest: they are never opened, parsed as a
 * document, rendered or executed, and they are discarded afterwards.
 */
export const DEFAULT_MAX_HASH_BYTES = 25 * 1024 * 1024;

const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

/** @param {Uint8Array|ArrayBuffer} bytes */
export async function hashBytes(bytes) {
  const [a, b] = await Promise.all([
    crypto.subtle.digest('SHA-256', bytes),
    crypto.subtle.digest('SHA-1', bytes),
  ]);
  return { sha256: hex(a), sha1: hex(b) };
}

function base64Length(b64) {
  const clean = String(b64).replace(/[^A-Za-z0-9+/]/g, '');
  return Math.floor((clean.length * 3) / 4);
}

function decodeBase64(b64) {
  const bin = atob(String(b64).replace(/[^A-Za-z0-9+/]/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Hash attachments parsed from a raw message (parseEml(raw, {keepData:true})).
 * Sets sha256 / sha1 / hashStatus and ALWAYS removes the raw `data`.
 * hashStatus: computed | too-large | unavailable | failed
 */
export async function hashEmlAttachments(attachments, { maxBytes = DEFAULT_MAX_HASH_BYTES } = {}) {
  for (const a of attachments) {
    const data = a.data;
    delete a.data;
    if (typeof data !== 'string') { a.hashStatus = 'unavailable'; continue; }
    if (base64Length(data) > maxBytes) { a.hashStatus = 'too-large'; continue; }
    try {
      const h = await hashBytes(decodeBase64(data));
      a.sha256 = h.sha256; a.sha1 = h.sha1; a.hashStatus = 'computed';
    } catch { a.hashStatus = 'failed'; }
  }
  return attachments;
}

/** Hash a File/Blob chosen by the user (dashboard "Check a file"). */
export async function hashFile(file, { maxBytes = DEFAULT_MAX_HASH_BYTES } = {}) {
  if (file.size > maxBytes) { const e = new Error('too-large'); e.code = 'too-large'; throw e; }
  return { ...(await hashBytes(await file.arrayBuffer())), size: file.size };
}
