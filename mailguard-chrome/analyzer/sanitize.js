/**
 * Text sanitisation helpers.
 *
 * Everything that originates from an email (subject, sender name, snippets,
 * URLs, file names ...) is untrusted. The UI never uses innerHTML for such
 * data, but every string that leaves the analyzer is ALSO passed through these
 * helpers (defence in depth):
 *   - control characters, bidi overrides and zero-width characters are removed
 *   - length is bounded
 *   - URLs are "defanged" so they cannot be clicked by accident
 */

const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
const BIDI_CHARS = /[؜‎‏‪-‮⁦-⁩]/g;
const ZERO_WIDTH_CHARS = /[­͏​-‍⁠⁡-⁤﻿]/g;

export function hasBidiControls(str) {
  return /[‪-‮⁦-⁩]/.test(String(str ?? ''));
}

export function hasZeroWidth(str) {
  return /[​-‍⁠﻿]/.test(String(str ?? ''));
}

/** Remove invisible / dangerous characters but keep line structure. */
export function stripInvisible(input) {
  return String(input ?? '')
    .replace(CONTROL_CHARS, ' ')
    .replace(BIDI_CHARS, '')
    .replace(ZERO_WIDTH_CHARS, '');
}

/** Single-line, bounded, display-safe text. */
export function safeText(input, max = 300) {
  let s = stripInvisible(input).replace(/\s+/g, ' ').trim();
  if (s.length > max) s = s.slice(0, Math.max(0, max - 1)) + '…';
  return s;
}

export function escapeHtml(input) {
  return String(input ?? '').replace(/[&<>"'`]/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]
  ));
}

/**
 * Make a URL non-clickable and obviously inert: hxxps://example[.]com/path
 * The result is for display only.
 */
export function defangUrl(url, max = 200) {
  const s = stripInvisible(url).replace(/\s+/g, '');
  const m = s.match(/^([a-z][a-z0-9+.-]*):(\/\/)?([^/?#]*)(.*)$/i);
  let out;
  if (m) {
    const scheme = m[1].replace(/^http/i, 'hxxp');
    const authority = m[3].replace(/\./g, '[.]').replace(/@/g, '[@]');
    out = `${scheme}${m[2] ? '://' : ':'}${authority}${m[4]}`;
  } else {
    out = s.replace(/\./g, '[.]');
  }
  return out.length > max ? out.slice(0, max - 1) + '…' : out;
}

/** Context snippet around a regex match, for evidence display. */
export function snippetAround(text, index, length, radius = 36) {
  const start = Math.max(0, index - radius);
  const end = Math.min(text.length, index + length + radius);
  let s = text.slice(start, end);
  s = safeText(s, 2 * radius + length + 4);
  return (start > 0 ? '…' : '') + s + (end < text.length ? '…' : '');
}

export function clampNumber(n, min, max, fallback = min) {
  const v = Number(n);
  if (!Number.isFinite(v)) return fallback;
  return Math.min(max, Math.max(min, v));
}
