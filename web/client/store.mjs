// Where a browser keeps its identity (V4-13c): IndexedDB.
//
// One record per handle:
//   { handle, serverId, serverPub, envelope, pending, unconfirmed, createdAt, rotatedAt }
// `envelope` is the MLDSAEK1 blob of the key the daemon currently accepts, and
// `pending` -- null except during a rotation -- is the NEW key's envelope.
// Nothing here is a secret in the clear: both envelopes are sealed under the
// passphrase, and the server's public key is public.
//
// THE .ek.next RULE, AS TRANSACTIONS (spec 10.2, erratum 33). The CLI writes
// <handle>.ek.next before sending ROTATE and renames it over <handle>.ek on the
// ACK. IndexedDB has no rename, but it has something better -- transactions
// that commit whole or not at all:
//   stagePending   writes `pending` in its own transaction, and RESOLVES ONLY
//                  WHEN IT HAS COMMITTED, so ROTATE is never sent before the
//                  new key is durable (every write asks for strict
//                  durability, F353);
//   promote        moves `pending` into `envelope` and clears `pending` in ONE
//                  transaction: there is no moment with two current keys, or none;
//   discardPending clears `pending`, and is called in one case only: a
//                  rotation whose own ROTATE never left this page (flows.mjs),
//                  for a key that rotation staged itself. Not when the current
//                  key logs in: that proves the daemon has not committed the
//                  pending key, not that it never will (F787, spec erratum
//                  175; this comment said otherwise until V4-380).
// Which of those to call after an interrupted rotation is client_key_plan's
// decision, the same function the CLI uses (flows.mjs).
//
// ONE ROTATION AT A TIME, IN EVERY TAB (V4-136, F218). A transaction makes one
// step whole; it does not make a rotation whole, and a rotation is four steps
// with the daemon in the middle. Two tabs rotating one identity interleaved
// them: the second found the first's pending key beside a current key that
// still logged in -- which is also what a crashed rotation looks like --
// discarded it and staged its own; the first's ROTATE then committed and its
// promote() moved the SECOND tab's key, one the daemon never saw, over the only
// copy of the key the daemon now accepted. So:
//   exclusive      runs a function while holding this identity's lock, a Web
//                  Lock shared by every tab of the origin (and released by the
//                  browser if the tab dies); flows.mjs rotates, and resolves an
//                  interrupted rotation, only inside it. `sharedLock` says
//                  whether the lock really spans tabs: where the browser has no
//                  Web Locks it is only this page's, and rotate refuses;
//   promote        takes the envelope the caller staged and promotes nothing
//                  else: a pending key somebody else put there is not this
//                  rotation's to promote.
//
// A KEY THE SITE HAS NOT CONFIRMED (V4-138, F220). The record is written
// BEFORE the site is asked to enroll the key -- the other order can leave an
// account whose only key was never stored -- so for a moment it holds a key
// the daemon has not seen. `unconfirmed` says so:
//   create         takes `unconfirmed: true` from an enrollment (flows.mjs);
//   confirm        clears it: the site said yes, or the key logged in.
// A record without the field (written before V4-138) is a confirmed one.
//
// MemoryStore has the same methods and no durability, for tests that run
// where IndexedDB does not (Node).

const DB_NAME = 'mldsa-authd';
const STORE = 'identities';

const done = (req) => new Promise((resolve, reject) => {
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});
const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const NOT_STAGED = 'the pending key is not the one this rotation staged; nothing was promoted';

// One holder per name within this page; the fallback where there are no Web Locks.
class PageLocks {
  constructor() { this.tails = new Map(); }
  async run(name, fn) {
    const before = this.tails.get(name) ?? Promise.resolve();
    let release; const mine = new Promise((r) => { release = r; });
    const tail = before.then(() => mine);
    this.tails.set(name, tail);
    await before;
    try { return await fn(); }
    finally { release(); if (this.tails.get(name) === tail) { this.tails.delete(name); } }
  }
}

// F353: what every write asks for. Browsers default to "relaxed" durability:
// `complete` fires once the write has been handed to the operating system,
// not once it is on disk. stagePending's promise -- the new key is durable
// before ROTATE is sent -- needs the second, as the CLI's fsync of the key
// file and its directory gives it. A browser that does not know the option
// ignores it.
const DURABLE = { durability: 'strict' };

const committed = (tx) => new Promise((resolve, reject) => {
  tx.oncomplete = () => resolve();
  // A request's error reaches the transaction BEFORE the transaction aborts,
  // and tx.error is set by the abort: this could reject with null, which a
  // page's `e.message` then turned into a TypeError inside its own catch
  // (F412). The request's error is the reason while the transaction has none.
  tx.onerror = (ev) => reject(tx.error ?? ev?.target?.error ?? new Error('transaction failed'));
  tx.onabort = () => reject(tx.error || new Error('transaction aborted'));
});

export class IdentityStore {
  static async open(name = DB_NAME) {
    const req = indexedDB.open(name, 1);
    req.onupgradeneeded = () => { req.result.createObjectStore(STORE, { keyPath: 'handle' }); };
    // V4-275 (F441): a page of a later release that opens this database at a
    // higher version waits until every open connection has closed. Without
    // a word: `done` listened for success and error only, so that page would
    // never finish starting. Today nothing opens above version 1; this is
    // here so that the first release that does is not stuck behind tabs
    // still running this code.
    let blocked = false;
    const s = new Promise((resolve, reject) => {
      req.onsuccess = () => {
        // Opened after all, once the other tab let go: too late for the
        // caller, who was told. Close it rather than leak it.
        if (blocked) { try { req.result.close(); } catch { /* gone */ } return; }
        resolve(req.result);
      };
      req.onerror = () => reject(req.error);
      req.onblocked = () => {
        blocked = true;
        reject(new Error('another tab of this site is still open on an older version; close it and reload'));
      };
    });
    return new IdentityStore(await s);
  }

  constructor(db) {
    this.db = db;
    this.pageLocks = new PageLocks();
    // ...and THIS code's side of that (F441): when a later page asks for a
    // higher version, this connection closes and lets it, rather than hold
    // it up for as long as this tab stays open. This tab's next use of the
    // store then fails, and says so.
    this.db.onversionchange = () => { this.db.close(); };
  }

  // Whether exclusive() excludes the other tabs of this origin too.
  get sharedLock() { return typeof navigator !== 'undefined' && !!navigator.locks; }

  async exclusive(handle, fn) {
    const name = `${this.db.name}:${handle}`;
    return this.sharedLock ? navigator.locks.request(name, () => fn()) : this.pageLocks.run(name, fn);
  }

  // Asks the browser not to evict this origin's storage. Browsers may say no
  // (and headless ones often do); the answer is returned, not assumed.
  static async persist() {
    return navigator.storage && navigator.storage.persist ? navigator.storage.persist() : false;
  }

  async get(handle) {
    const tx = this.db.transaction(STORE, 'readonly');
    return (await done(tx.objectStore(STORE).get(handle))) ?? null;
  }

  // What a FRESH connection says of `handle`: the record, or null (F603).
  // When the origin's storage is cleared, the browser closes this object's
  // connection, and get() then throws; it does not answer "no record". A
  // caller that must tell a key that is gone from one it merely could not
  // read asks here. Opened as open() opens, so a database that was deleted
  // is made again, empty, with its store.
  async reread(handle) {
    const fresh = await IdentityStore.open(this.db.name);
    try { return await fresh.get(handle); } finally { try { fresh.db.close(); } catch { /* gone */ } }
  }

  async list() {
    const tx = this.db.transaction(STORE, 'readonly');
    return done(tx.objectStore(STORE).getAll());
  }

  // A newly enrolled identity. Refuses to overwrite one: an existing record
  // may hold the only copy of a key the daemon accepts.
  async create({ handle, serverId, serverPub, envelope, unconfirmed = false }) {
    const tx = this.db.transaction(STORE, 'readwrite', DURABLE);
    const os = tx.objectStore(STORE);
    os.add({ handle, serverId, serverPub, envelope, pending: null, unconfirmed: unconfirmed === true,
             createdAt: Date.now(), rotatedAt: null });
    await committed(tx);
  }

  async confirm(handle) {
    await this.#update(handle, (r) => { r.unconfirmed = false; });
  }

  async stagePending(handle, envelope) {
    await this.#update(handle, (r) => {
      if (r.pending) { throw new Error('a rotation is already pending; resolve it first'); }
      r.pending = envelope;
    });
  }

  async promote(handle, staged) {
    await this.#update(handle, (r) => {
      if (!r.pending) { throw new Error('nothing pending to promote'); }
      if (!staged || !sameBytes(r.pending, staged)) { throw new Error(NOT_STAGED); }
      r.envelope = r.pending;
      r.pending = null;
      r.rotatedAt = Date.now();
    });
  }

  async discardPending(handle) {
    await this.#update(handle, (r) => { r.pending = null; });
  }

  async remove(handle) {
    const tx = this.db.transaction(STORE, 'readwrite', DURABLE);
    tx.objectStore(STORE).delete(handle);
    await committed(tx);
  }

  // Read-modify-write inside ONE readwrite transaction; resolves on commit.
  async #update(handle, change) {
    const tx = this.db.transaction(STORE, 'readwrite', DURABLE);
    const os = tx.objectStore(STORE);
    const r = await done(os.get(handle));
    if (!r) { tx.abort(); throw new Error(`no identity for ${handle}`); }
    try { change(r); } catch (e) { tx.abort(); throw e; }
    os.put(r);
    await committed(tx);
  }
}

export class MemoryStore {
  constructor() { this.m = new Map(); this.pageLocks = new PageLocks(); }
  get sharedLock() { return true; }                 // one process is all there is
  async exclusive(handle, fn) { return this.pageLocks.run(handle, fn); }
  async get(handle) { const r = this.m.get(handle); return r ? { ...r } : null; }
  async reread(handle) { const r = this.m.get(handle); return r ? { ...r } : null; }
  async list() { return [...this.m.values()].map((r) => ({ ...r })); }
  async create(r) {
    if (this.m.has(r.handle)) { throw new Error('exists'); }
    this.m.set(r.handle, { ...r, pending: null, unconfirmed: r.unconfirmed === true, createdAt: Date.now(), rotatedAt: null });
  }
  async confirm(handle) {
    const r = this.m.get(handle);
    if (!r) { throw new Error(`no identity for ${handle}`); }
    r.unconfirmed = false;
  }
  async stagePending(handle, envelope) {
    const r = this.m.get(handle);
    if (r.pending) { throw new Error('a rotation is already pending; resolve it first'); }
    r.pending = envelope;
  }
  async promote(handle, staged) {
    const r = this.m.get(handle);
    if (!r.pending) { throw new Error('nothing pending to promote'); }
    if (!staged || !sameBytes(r.pending, staged)) { throw new Error(NOT_STAGED); }
    r.envelope = r.pending; r.pending = null; r.rotatedAt = Date.now();
  }
  async discardPending(handle) { this.m.get(handle).pending = null; }
  async remove(handle) { this.m.delete(handle); }
}
