/**
 * Persistent storage for imported threat lists (IndexedDB).
 *
 * IndexedDB is used instead of chrome.storage.local because lists can hold
 * hundreds of thousands of entries (storage.local is capped at ~10 MB). The
 * service worker and the dashboard run on the same extension origin, so both
 * see the same database. Content scripts run on the web page's origin and
 * can never read it.
 *
 * Layout: store "meta" (one small record per list) and store "data"
 * (the indicator arrays, keyed by list id) so listing lists stays cheap.
 */

import { LIMITS, countEntries } from './parser.js';

const DB_NAME = 'mailguard-ioc';
const VERSION_KEY = 'mg.ioc.version';

function open(idb) {
  return new Promise((resolve, reject) => {
    const req = idb.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore('meta', { keyPath: 'id' });
      req.result.createObjectStore('data');
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function run(idb, stores, mode, fn) {
  return open(idb).then((db) => new Promise((resolve, reject) => {
    const tx = db.transaction(stores, mode);
    let result;
    try { result = fn(...stores.map((s) => tx.objectStore(s))); } catch (e) { db.close(); reject(e); return; }
    tx.oncomplete = () => { db.close(); resolve(result && typeof result === 'object' && 'readyState' in result ? result.result : result); };
    tx.onerror = () => { db.close(); reject(tx.error); };
    tx.onabort = () => { db.close(); reject(tx.error || new Error('transaction aborted')); };
  }));
}

const reqAll = (store) => store.getAll();

/** @param {{idb?: IDBFactory, bumpVersion?: ()=>Promise<void>}} [deps] injectable for tests */
export function createIocStore(deps = {}) {
  const idb = deps.idb || globalThis.indexedDB;
  const bump = deps.bumpVersion || (async () => {
    try { await chrome.storage.local.set({ [VERSION_KEY]: Date.now() }); } catch { /* not in an extension context */ }
  });

  const store = {
    /** Metadata of all lists, newest first. */
    async listLists() {
      const rows = await run(idb, ['meta'], 'readonly', (m) => reqAll(m));
      return (rows || []).sort((a, b) => b.addedAt - a.addedAt);
    },

    async totalEntries() {
      return (await store.listLists()).reduce((n, l) => n + (l.enabled ? l.total : 0), 0);
    },

    /**
     * @param {{name:string, sourceFile?:string, entries:{domains?:string[],urls?:string[],ips?:string[],sha256?:string[],sha1?:string[]}, replaceId?:string}} p
     */
    async saveList({ name, sourceFile = '', entries, replaceId = null }) {
      const total = countEntries(entries);
      if (!total) throw new Error('empty-list');
      const existing = await store.listLists();
      const others = existing.filter((l) => l.id !== replaceId).reduce((n, l) => n + l.total, 0);
      if (others + total > LIMITS.maxTotalEntries) throw new Error('quota-exceeded');
      const id = replaceId || (globalThis.crypto?.randomUUID ? crypto.randomUUID() : `l${Date.now()}${Math.random().toString(16).slice(2)}`);
      const meta = {
        id, name: String(name || 'Daftar impor').trim().slice(0, 80) || 'Daftar impor', sourceFile: String(sourceFile).slice(0, 200),
        addedAt: Date.now(), enabled: true, total,
        counts: { domains: entries.domains?.length || 0, urls: entries.urls?.length || 0, ips: entries.ips?.length || 0, sha256: entries.sha256?.length || 0, sha1: entries.sha1?.length || 0 },
      };
      const data = { domains: entries.domains || [], urls: entries.urls || [], ips: entries.ips || [], sha256: entries.sha256 || [], sha1: entries.sha1 || [] };
      await run(idb, ['meta', 'data'], 'readwrite', (m, d) => { m.put(meta); d.put(data, id); });
      await bump();
      return meta;
    },

    async setEnabled(id, enabled) {
      await run(idb, ['meta'], 'readwrite', (m) => {
        const g = m.get(id);
        g.onsuccess = () => { if (g.result) m.put({ ...g.result, enabled: !!enabled }); };
      });
      await bump();
    },

    async rename(id, name) {
      await run(idb, ['meta'], 'readwrite', (m) => {
        const g = m.get(id);
        g.onsuccess = () => { if (g.result) m.put({ ...g.result, name: String(name).trim().slice(0, 80) || g.result.name }); };
      });
      await bump();
    },

    async deleteList(id) {
      await run(idb, ['meta', 'data'], 'readwrite', (m, d) => { m.delete(id); d.delete(id); });
      await bump();
    },

    async clearAll() {
      await run(idb, ['meta', 'data'], 'readwrite', (m, d) => { m.clear(); d.clear(); });
      await bump();
    },

    /** Full indicator arrays of one list (for export). */
    async getData(id) {
      return run(idb, ['data'], 'readonly', (d) => d.get(id));
    },

    /** Enabled lists with their indicators, ready for createIocIndex(). */
    async loadEnabled() {
      const metas = (await store.listLists()).filter((l) => l.enabled);
      if (!metas.length) return [];
      const datas = await run(idb, ['data'], 'readonly', (d) => metas.map((l) => d.get(l.id)));
      // run() resolves with the array of IDBRequests; read their results after the transaction completed
      return metas.map((l, i) => ({ id: l.id, name: l.name, enabled: true, ...(datas[i]?.result || {}) }));
    },
  };
  return store;
}

export const IOC_VERSION_KEY = VERSION_KEY;
