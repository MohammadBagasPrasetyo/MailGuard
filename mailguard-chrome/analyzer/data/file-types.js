/**
 * File-type knowledge for attachment and download-link analysis.
 * MailGuard only ever inspects NAMES and DECLARED MIME TYPES; it never reads,
 * opens or executes attachment contents.
 */

/** Programs / installers / launchers. Value = confidence that the type is dangerous in email. */
export const EXECUTABLE_EXT = new Map([
  ['exe', 1], ['scr', 1], ['com', 1], ['pif', 1], ['msi', 1], ['msp', 1], ['dll', 1], ['cpl', 1],
  ['ocx', 1], ['sys', 1], ['drv', 1], ['gadget', 1], ['application', 1], ['appx', 0.9], ['msix', 0.9],
  ['appxbundle', 0.9], ['msixbundle', 0.9], ['appinstaller', 0.95], ['jar', 0.95], ['jnlp', 0.9],
  ['apk', 0.95], ['pkg', 0.85], ['deb', 0.8], ['rpm', 0.8], ['run', 0.85], ['bin', 0.7], ['xll', 1], ['wll', 1],
  // scripts & launchers
  ['bat', 0.95], ['cmd', 0.95], ['vbs', 0.95], ['vbe', 0.95], ['js', 0.9], ['jse', 0.95], ['wsf', 0.95],
  ['wsh', 0.95], ['ps1', 0.95], ['psm1', 0.9], ['ps1xml', 0.9], ['psc1', 0.9], ['hta', 0.95], ['reg', 0.9],
  ['inf', 0.85], ['scf', 0.85], ['url', 0.85], ['lnk', 0.95], ['chm', 0.85], ['settingcontent-ms', 0.95],
  ['library-ms', 0.9], ['msc', 0.85], ['sct', 0.9], ['sh', 0.85], ['bash', 0.85], ['command', 0.85],
  ['py', 0.7], ['pyw', 0.8], ['pl', 0.6], ['rb', 0.6], ['vb', 0.8], ['vba', 0.85], ['iqy', 0.9], ['slk', 0.7],
]);

export const MACRO_EXT = new Set(['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'xlsb', 'pptm', 'potm', 'ppam', 'ppsm', 'sldm']);
export const LEGACY_OFFICE_EXT = new Set(['doc', 'dot', 'xls', 'xlt', 'xla', 'ppt', 'pot', 'pps']);
export const ARCHIVE_EXT = new Set(['zip', 'rar', '7z', 'gz', 'tgz', 'tar', 'bz2', 'xz', 'cab', 'arj', 'ace', 'lzh', 'lha', 'z', 'zipx', 'cpio', 'ar', 'zst']);
export const CONTAINER_EXT = new Set(['iso', 'img', 'vhd', 'vhdx', 'dmg', 'udf', 'wim']);
export const HTML_EXT = new Set(['html', 'htm', 'shtml', 'xhtml', 'mht', 'mhtml', 'svg', 'svgz']);

/** Extensions that look harmless to a user - used for double-extension detection. */
export const DOCLIKE_EXT = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'csv', 'jpg', 'jpeg', 'png', 'gif', 'bmp',
  'tif', 'tiff', 'mp3', 'mp4', 'odt', 'ods', 'odp', 'zip', 'eml', 'msg', 'invoice', 'receipt',
]);

export const DANGEROUS_MIME = new Set([
  'application/x-msdownload', 'application/x-msdos-program', 'application/x-dosexec', 'application/x-executable',
  'application/vnd.microsoft.portable-executable', 'application/x-sh', 'application/x-csh', 'application/x-bat',
  'application/x-msi', 'application/java-archive', 'application/x-java-archive', 'application/x-java-jnlp-file',
  'application/hta', 'application/x-ms-shortcut', 'application/x-powershell', 'application/x-javascript',
  'application/javascript', 'text/javascript', 'application/vnd.android.package-archive',
  'application/x-apple-diskimage', 'application/x-iso9660-image', 'application/x-ms-installer',
  'application/x-msdos-windows', 'application/x-winexe', 'application/x-vbscript', 'text/vbscript',
  'application/vnd.ms-cab-compressed', 'application/x-ms-application', 'application/x-ms-wmz',
]);

/** Coarse category of a MIME type, used for extension/MIME mismatch checks. */
export function mimeCategory(mime) {
  const m = String(mime || '').toLowerCase().split(';')[0].trim();
  if (!m || m === 'application/octet-stream' || m === 'binary/octet-stream') return 'generic';
  if (DANGEROUS_MIME.has(m)) return 'executable';
  if (m.startsWith('image/')) return 'image';
  if (m === 'application/pdf') return 'pdf';
  if (m.startsWith('text/html') || m === 'application/xhtml+xml') return 'html';
  if (m.startsWith('text/')) return 'text';
  if (m.includes('zip') || m.includes('rar') || m.includes('7z') || m.includes('tar') || m.includes('gzip') || m.includes('compressed')) return 'archive';
  if (m.includes('officedocument') || m.includes('msword') || m.includes('ms-excel') || m.includes('ms-powerpoint')) return 'office';
  if (m.startsWith('audio/') || m.startsWith('video/')) return 'media';
  return 'other';
}

/** Category implied by the extension (null if unknown). */
export function extCategory(ext) {
  const e = String(ext || '').toLowerCase();
  if (!e) return null;
  if (EXECUTABLE_EXT.has(e)) return 'executable';
  if (e === 'pdf') return 'pdf';
  if (['jpg', 'jpeg', 'png', 'gif', 'bmp', 'tif', 'tiff', 'webp', 'ico'].includes(e)) return 'image';
  if (['txt', 'csv', 'log', 'md'].includes(e)) return 'text';
  if (HTML_EXT.has(e)) return 'html';
  if (ARCHIVE_EXT.has(e)) return 'archive';
  if (['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'odt', 'ods', 'odp'].includes(e) || MACRO_EXT.has(e)) return 'office';
  return null;
}
