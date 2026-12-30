/**
 * API-key vault.
 *
 * Keys are never in source code and never stored in clear text.
 *  - Mode "device" (default): AES-GCM-256 with a NON-EXTRACTABLE CryptoKey kept
 *    in IndexedDB. Ciphertext sits in chrome.storage.local. This protects
 *    against casual reads of storage dumps / backups; it cannot protect
 *    against malware that already controls the browser profile.
 *  - Mode "passphrase": the key is derived with PBKDF2-SHA256 (310k rounds)
 *    from a user passphrase that is never stored. After unlocking, the
 *    derived key lives only in chrome.storage.session (memory, cleared when
 *    the browser closes).
 *
 * Only the service worker ever decrypts a key. There is deliberately no
 * message that returns a key to any UI.
 */

const VAULT_KEY = 'mg.vault';
const SESSION_KEY = 'mg.vaultKey';
const DB_NAME = 'mailguard-vault';
const PBKDF2_ITERATIONS = 310000;

const enc = new TextEncoder();
const dec = new TextDecoder();

const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

/* ------------------------------ IndexedDB device key ------------------------------ */

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idb(mode, fn) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', mode);
      const result = fn(tx.objectStore('keys'));
      tx.oncomplete = () => resolve(result?.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

async function getDeviceKey(create = true) {
  let key = await idb('readonly', (s) => s.get('device'));
  if (!key && create) {
    key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await idb('readwrite', (s) => s.put(key, 'device'));
  }
  return key || null;
}

const deleteDeviceKey = () => idb('readwrite', (s) => s.delete('device'));

/* ------------------------------ vault state ------------------------------ */

async function readVault() {
  const v = (await chrome.storage.local.get(VAULT_KEY))[VAULT_KEY];
  return v && v.v === 1 ? v : { v: 1, mode: 'device', secrets: {} };
}

const writeVault = (vault) => chrome.storage.local.set({ [VAULT_KEY]: vault });

async function deriveRaw(passphrase, saltB64) {
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: fromB64(saltB64), iterations: PBKDF2_ITERATIONS }, base, 256);
}

const importAes = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

async function activeKey(vault) {
  if (vault.mode === 'passphrase') {
    const raw = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
    return raw ? importAes(fromB64(raw)) : null;
  }
  return getDeviceKey(true);
}

async function encrypt(key, plaintext, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(plaintext));
  return { iv: toB64(iv), ct: toB64(ct) };
}

async function decrypt(key, box, aad) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(box.iv), additionalData: enc.encode(aad) }, key, fromB64(box.ct));
  return dec.decode(pt);
}

/* ------------------------------ public API ------------------------------ */

export async function status() {
  const vault = await readVault();
  const unlocked = vault.mode === 'device' || !!(await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
  return { mode: vault.mode, locked: !unlocked, stored: Object.keys(vault.secrets) };
}

export async function hasSecret(provider) {
  return !!(await readVault()).secrets[provider];
}

/** @returns {Promise<string|null>} null when missing or locked */
export async function getSecret(provider) {
  const vault = await readVault();
  const box = vault.secrets[provider];
  if (!box) return null;
  const key = await activeKey(vault);
  if (!key) return null;
  try {
    return await decrypt(key, box, `mailguard:${provider}`);
  } catch {
    return null;
  }
}

export async function setSecret(provider, value) {
  const clean = String(value ?? '').trim();
  if (!/^[A-Za-z0-9_\-:.]{8,256}$/.test(clean)) throw new Error('Format kunci API tampaknya tidak valid (8-256 karakter: huruf, angka, _ - : .)');
  const vault = await readVault();
  const key = await activeKey(vault);
  if (!key) throw new Error('Brankas terkunci. Buka dulu dengan frasa sandi Anda.');
  vault.secrets[provider] = await encrypt(key, clean, `mailguard:${provider}`);
  await writeVault(vault);
}

export async function deleteSecret(provider) {
  const vault = await readVault();
  delete vault.secrets[provider];
  await writeVault(vault);
}

async function reencryptAll(vault, oldKey, newKey) {
  const next = {};
  for (const [provider, box] of Object.entries(vault.secrets)) {
    const plain = await decrypt(oldKey, box, `mailguard:${provider}`);
    next[provider] = await encrypt(newKey, plain, `mailguard:${provider}`);
  }
  return next;
}

export async function enablePassphrase(passphrase) {
  if (String(passphrase).length < 8) throw new Error('Frasa sandi minimal 8 karakter.');
  const vault = await readVault();
  if (vault.mode === 'passphrase') throw new Error('Perlindungan frasa sandi sudah aktif.');
  const oldKey = await getDeviceKey(true);
  const salt = toB64(crypto.getRandomValues(new Uint8Array(16)));
  const raw = await deriveRaw(passphrase, salt);
  const newKey = await importAes(raw);
  const secrets = await reencryptAll(vault, oldKey, newKey);
  const verifier = await encrypt(newKey, 'mailguard-vault-ok', 'mailguard:verifier');
  await writeVault({ v: 1, mode: 'passphrase', salt, verifier, secrets });
  await chrome.storage.session.set({ [SESSION_KEY]: toB64(raw) });
  await deleteDeviceKey();
}

export async function unlock(passphrase) {
  const vault = await readVault();
  if (vault.mode !== 'passphrase') return true;
  const raw = await deriveRaw(passphrase, vault.salt);
  try {
    const ok = await decrypt(await importAes(raw), vault.verifier, 'mailguard:verifier');
    if (ok !== 'mailguard-vault-ok') return false;
  } catch {
    return false;
  }
  await chrome.storage.session.set({ [SESSION_KEY]: toB64(raw) });
  return true;
}

export const lock = () => chrome.storage.session.remove(SESSION_KEY);

export async function disablePassphrase(passphrase) {
  const vault = await readVault();
  if (vault.mode !== 'passphrase') return;
  if (!(await unlock(passphrase))) throw new Error('Frasa sandi salah.');
  const oldKey = await activeKey(vault);
  const newKey = await getDeviceKey(true);
  const secrets = await reencryptAll(vault, oldKey, newKey);
  await writeVault({ v: 1, mode: 'device', secrets });
  await chrome.storage.session.remove(SESSION_KEY);
}

export async function wipe() {
  await chrome.storage.local.remove(VAULT_KEY);
  await chrome.storage.session.remove(SESSION_KEY);
  try { await deleteDeviceKey(); } catch { /* no device key */ }
}
