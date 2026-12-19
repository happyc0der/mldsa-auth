// What a page does with the client and the store (V4-13c): log in -- after
// recovering an interrupted rotation, if there is one -- and rotate.
//
// The rules are the CLI's (client_cli.c), and the decision is literally the
// same function, client_key_plan in the core:
//   * a pending key exists only if a rotation was interrupted;
//   * the CURRENT key logging in proves the daemon has not committed the
//     pending one -- not that it never will (F787): a ROTATE that left an
//     earlier attempt may still arrive. So nothing discards it on that: a
//     login leaves it alone, and rotate offers the same key again, as the
//     CLI's rotate does;
//   * the pending key logging in (and the current one not) means the daemon
//     committed and the ACK was lost -- promote it;
//   * neither -> refuse, and change NOTHING: guessing here destroys the only
//     copy of a live key.
// A probe is a real handshake with the daemon, because "is this key current"
// is a fact only the daemon holds; "the envelope opens" says nothing about it.
//
// `store` is an IdentityStore (IndexedDB) in a page, a MemoryStore in Node.

export const KEY_PLAN = { USE_EK: 0, PROMOTE_NEXT: 1, REFUSE: 2 };

export class RecoveryRefused extends Error {
  constructor(handle) {
    super(`neither the current nor the pending key of ${handle} authenticates; nothing has been changed`);
    this.name = 'RecoveryRefused';
  }
}

// A recovery that could not be decided (V4-147, F226): at least one key never
// reached the daemon's verdict -- it would not open, or the daemon could not
// be asked. That is not the daemon refusing it, and the remedy is to try
// again (the right passphrase, a reachable site), not a new enrollment.
export class RecoveryUnresolved extends Error {
  constructor(message) {
    super(message);
    this.name = 'RecoveryUnresolved';
  }
}

export class PinMismatch extends Error {
  constructor(handle) {
    super(`the server key this page offers is not the one ${handle} pinned at enrollment; nothing was sent`);
    this.name = 'PinMismatch';
  }
}

// The site REFUSED to enroll a key: it answered, and the answer was no. Thrown
// by the `submit` a page hands to enroll(), and by nothing else.
export class EnrollRefused extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'EnrollRefused';
  }
}

// The site did not say whether it enrolled a key. The key is kept (`handle`).
export class EnrollUnconfirmed extends Error {
  constructor(handle, cause) {
    super(`the site did not confirm the enrollment (${cause && cause.message ? cause.message : cause}); ` +
          `${handle} is kept on this device: try to log in with it before enrolling again`);
    this.name = 'EnrollUnconfirmed';
    this.handle = handle;
  }
}

// A key was not forgotten: the store does not hold it, or the site confirmed it.
export class ForgetRefused extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'ForgetRefused';
  }
}

const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// FORGETTING A KEY THE SITE NEVER CONFIRMED (V4-140). An enrollment the site
// did not answer leaves its key marked unconfirmed, and if the site in fact
// never enrolled it nothing would ever confirm it: it stayed on the login
// page for good. This removes such a key, and no other: a confirmed key is
// an account's key, and this is not the way to give one up. The check and the
// removal run under the identity's lock, so a key that a login in another tab
// has just confirmed is seen confirmed and left.
//
// What it cannot know: whether the daemon enrolled the key. If it did, and
// the person forgets it here without having logged in with it, that account
// needs a recovery code. The page says so before it calls this.
export async function forgetUnconfirmed(store, handle) {
  // The lock that keeps a Forget from removing a key another tab is enrolling
  // or logging in with must span tabs (F303, F409); without Web Locks it is
  // this page's only, so a Forget is refused, as a rotation is (V4-281, F462).
  if (!store.sharedLock) {
    throw new ForgetRefused('this browser cannot keep another tab from using this key while it is removed ' +
                            '(no Web Locks); it was not removed');
  }
  return store.exclusive(handle, async () => {
    const r = await store.get(handle);
    if (!r) { throw new ForgetRefused(`no identity for ${handle} on this device`); }
    if (r.unconfirmed !== true) { throw new ForgetRefused(`${handle} is an enrolled key; it was not removed`); }
    await store.remove(handle);
  });
}

// The server identity a login or a rotation trusts is the one pinned when the
// identity was enrolled (spec 14, erratum 54, audit F137), not whatever the
// page offers this time. A page that offers another is refused before anything
// is sent: either the server's key changed, which needs a new enrollment, or
// what served the page is not the site this identity was enrolled with. What
// it cannot do: the page's own code also comes over TLS, and code that is not
// the site's need not call this at all (docs/v4/threat-model.md).
async function pinned(store, params) {
  const r = await store.get(params.handle);
  if (!r) { throw new Error(`no identity for ${params.handle}`); }
  if ((params.serverId !== undefined && params.serverId !== r.serverId) ||
      (params.serverPub !== undefined && !sameBytes(params.serverPub, r.serverPub))) {
    throw new PinMismatch(params.handle);
  }
  return { ...params, serverId: r.serverId, serverPub: r.serverPub };
}

// Logs in with a key and says what came of it: 'live' if the daemon accepted
// it (the session is closed), otherwise
//   'refused'   the daemon had the key and did not accept it: both handshake
//               frames went and the core read its answer, or its silence;
//   'unopened'  the key never left: the envelope did not open (a wrong
//               passphrase, a damaged record);
//   'unasked'   anything else -- no connection, no answer in time.
// Only 'refused' is a fact about the key (V4-147, F226). A login code obtained
// this way is simply never used -- it expires on its own, exactly as the CLI's
// probes do.
async function probe(client, params, envelope) {
  try {
    const s = await client.login({ ...params, envelope, timeoutMs: params.probeTimeoutMs ?? 5000 });
    await s.close();
    return { verdict: 'live' };
  } catch (e) {
    const core = e?.name === 'AuthdError';
    // F431: 'daemon-could-not-answer' is the daemon's ERROR(0x05) in place of
    // a login code. It had the key and could not record the login, which is
    // not a refusal of the key.
    const judged = core && e.statusName !== 'daemon-could-not-answer';
    const verdict = judged && e.framesSent >= 2 ? 'refused' : judged && e.framesSent === 0 ? 'unopened' : 'unasked';
    return { verdict, why: String(e?.message ?? e) };
  }
}

// The envelope to log in with, after resolving an interrupted rotation.
// `events` (optional) receives one string per decision, for the page to show.
//
// A pending key is resolved only while holding the identity's lock (V4-136,
// F218): a pending key beside a live current key is what a crashed rotation
// leaves, and also what a rotation running in another tab looks like half way.
// The lock tells them apart -- the running one holds it, so this waits for it
// and then reads the record again.
export async function resolveKey(client, store, handle, params, events = () => {}) {
  const r = await store.get(handle);
  if (!r) { throw new Error(`no identity for ${handle}`); }
  if (!r.pending) { return r.envelope; }
  return store.exclusive(handle, () => resolveHeld(client, store, handle, params, events));
}

// resolveKey for a caller that already holds the identity's lock.
async function resolveHeld(client, store, handle, params, events) {
  const r = await store.get(handle);
  if (!r) { throw new Error(`no identity for ${handle}`); }
  if (!r.pending) { return r.envelope; }

  events('a rotation was interrupted; asking the daemon which key is live');
  const ek = await probe(client, params, r.envelope);
  const next = ek.verdict === 'live' ? { verdict: 'untried' } : await probe(client, params, r.pending);
  switch (client.keyPlan(ek.verdict === 'live', 1, next.verdict === 'live')) {
  case KEY_PLAN.USE_EK:
    events('the current key is live; the pending one has not been committed');
    return r.envelope;
  case KEY_PLAN.PROMOTE_NEXT:
    await store.promote(handle, r.pending);
    events('completed the interrupted rotation');
    return r.pending;
  default:
    break;
  }
  if (ek.verdict === 'refused' && next.verdict === 'refused') {
    events('neither key authenticates; nothing has been changed');
    throw new RecoveryRefused(handle);
  }
  // Not both refused, so the daemon's answer is not known (F226).
  const unasked = [ek, next].find((p) => p.verdict === 'unasked');
  let msg;
  if (unasked) {
    msg = `could not ask the daemon which key of ${handle} is live (${unasked.why})`;
  } else if (ek.verdict === 'unopened' && next.verdict === 'unopened') {
    msg = `neither key of ${handle} could be opened (${ek.why}), so the daemon was not asked`;
  } else if (ek.verdict === 'refused') {
    msg = `the current key of ${handle} does not authenticate and the pending key could not be opened (${next.why})`;
  } else {
    msg = `the pending key of ${handle} does not authenticate and the current key could not be opened (${ek.why})`;
  }
  events('the interrupted rotation could not be resolved; nothing has been changed');
  throw new RecoveryUnresolved(`${msg}; nothing has been changed`);
}

// Logs in. `params` = { url, serverId, serverPub, handle, passphrase, ... } as
// AuthdClient.login takes them, minus the envelope, which comes from the store.
// The server identity comes from the store too; one the page offers must match.
export async function login(client, store, params, events) {
  const p = await pinned(store, params);
  // F409: a login with a key the site never confirmed holds the identity's
  // lock from before the key is used until the mark is cleared. Without it
  // the key could be forgotten (by this page, or another tab) while the
  // login was in flight: forgetUnconfirmed saw the mark still set and
  // removed the record, the daemon then accepted the key, and the session
  // that came back was for an account whose only key was no longer stored.
  // A confirmed key cannot be forgotten, so an ordinary login takes no lock.
  if ((await store.get(p.handle))?.unconfirmed === true) {
    return store.exclusive(p.handle, async () => {
      const envelope = await resolveHeld(client, store, p.handle, p, events ?? (() => {}));
      const s = await client.login({ ...p, envelope });
      await confirmQuietly(store, p.handle);
      return s;
    });
  }
  const envelope = await resolveKey(client, store, p.handle, p, events);
  const s = await client.login({ ...p, envelope });
  await confirmQuietly(store, p.handle);
  return s;
}

// The daemon accepted the key, so it was enrolled after all (F220). The
// login has succeeded either way: a store that cannot record that says so
// the next time.
// Resolves to what the store now says (F584), for a caller that has something
// to tell the user: 'confirmed'; 'marked' when the mark could not be cleared;
// 'gone' when the record is not there at all (F594, F597: storage cleared
// meanwhile), which is a different thing to tell a user -- the key is lost.
//
// F603: a store that THROWS is asked again through a fresh connection. That
// is what a browser's store does when the origin's storage is cleared: its
// connection is closed, and every call fails. It was read as "still marked",
// so the case F597 was written for was reported as a key to log in with.
//
// F611: the second look has an END, and only a caller that will use the
// answer asks for it (`look`). A fresh connection opened while another tab
// holds the database through a delete or an upgrade gets no event at all,
// so reread() never settled: enroll hung, holding the identity's lock, after
// the site had enrolled the key; and login and rotate, which do not use the
// answer, hung with it. Two seconds without an answer is "not known".
const REREAD_MS = 2000;
async function confirmQuietly(store, handle, look = false) {
  const again = async () => {
    if (!look || typeof store.reread !== 'function') { return undefined; }
    let timer;
    try {
      return await Promise.race([store.reread(handle),
                                 new Promise((r) => { timer = setTimeout(() => r(undefined), REREAD_MS); })]);
    } catch { return undefined; }              // nothing can be read: not known to be gone
    finally { clearTimeout(timer); }
  };
  let rec;
  try { rec = await store.get(handle); }
  catch {
    rec = await again();
    if (rec === undefined) { return 'marked'; }
    return rec ? 'marked' : 'gone';            // readable only through another connection: not confirmed here
  }
  if (!rec) { return 'gone'; }
  try {
    if (rec.unconfirmed) { await store.confirm(handle); }
    return 'confirmed';
  } catch {
    return (await again()) === null ? 'gone' : 'marked';
  }
}

// Makes a key and has the site enroll it (V4-138, F220).
// `submit({ handle, publicImage })` asks the site; it resolves when the site
// enrolled the key, throws EnrollRefused when the site answered no, and throws
// anything else when there was no answer to read (no connection, a 5xx).
//
// The key is stored BEFORE the site is asked: the other order can enroll a key
// that is then not stored, and an account whose only key is lost has no way
// back in. So what is stored is marked unconfirmed until the site answers:
//   yes        confirmed;
//   no         removed -- the daemon never took this key, and left in the
//              store it was offered at every login beside the real one;
//   no answer  KEPT, still unconfirmed. The daemon may have enrolled it and
//              the answer been lost, and then this is the account's only key.
//              A login with it settles the question (login() confirms it).
export async function enroll(client, store, { serverId, serverPub, passphrase }, submit) {
  // F736 (V4-352): the pin is PARSED before a key is made for it. What the
  // site said its server key is was stored as given -- an error page, an
  // empty string, "undefined" -- and the site then enrolled a key whose
  // every login failed at "server-key: bad-format", with nothing to re-pin.
  client.checkServerPin(serverPub, serverId);
  const id = client.newIdentity(passphrase);            // refused inside wasm if the policy says no
  // The identity's lock is held from before the record exists until the
  // site's answer has been acted on (F303). forgetUnconfirmed checks and
  // removes under this lock, and until enroll took it too that protected
  // nothing here: another tab could forget the key while the site was
  // enrolling it, and the account's only key was gone.
  return store.exclusive(id.handle, async () => {
    await store.create({ handle: id.handle, serverId, serverPub, envelope: id.envelope, unconfirmed: true });
    let answer;
    try {
      answer = await submit({ handle: id.handle, publicImage: id.publicImage });
    } catch (e) {
      // F578: the site's refusal is what the caller is told, whatever the
      // store then does. A remove that failed threw in its place, and the
      // page showed a store error for an enrollment the site had refused.
      if (e instanceof EnrollRefused) { await store.remove(id.handle).catch(() => {}); throw e; }
      throw new EnrollUnconfirmed(id.handle, e);
    }
    // F578: the site said yes, so the enrollment succeeded. A store that
    // cannot record the confirmation says so at the next login, which clears
    // the mark (F220), as login itself has always done. Thrown from here it
    // told the user their enrollment had failed, with the invitation spent.
    // `confirmed` is false when that could not be recorded (F584): the login
    // page will then list the key as not confirmed and offer to forget it,
    // though the site has it, until one login clears the mark. The caller
    // says so.
    // `stored` is false when the key is no longer in this browser at all
    // (F597). The site has enrolled a key nobody holds: the caller must not
    // tell the user to log in with it.
    const state = await confirmQuietly(store, id.handle, true);
    return { handle: id.handle, answer, confirmed: state === 'confirmed', stored: state !== 'gone' };
  });
}

// Rotates to a fresh key under the same passphrase (spec 10.2).
// The whole of it runs holding the identity's lock, so a second rotation -- in
// this tab or another -- starts only when this one has finished, and finds
// this one's result rather than its half-way state (V4-136, F218).
export async function rotate(client, store, offered, events = () => {}) {
  const params = await pinned(store, offered);
  if (!store.sharedLock) {
    throw new Error('this browser cannot keep two tabs from rotating at once (no Web Locks); nothing was changed');
  }
  return store.exclusive(params.handle, () => rotateHeld(client, store, params, events));
}

// May a key be enrolled under the account name typed, while this browser's
// session holds a recovery for `recoveringUser`? (V4-188, F267.) The site
// enrolls into the recovering account whatever is typed, so a DIFFERENT name
// is refused before any key is made; no name, or that account's own, is the
// recovery being finished. Returns null, or the reason to show.
export function recoveryNameProblem(typed, recoveringUser) {
  const name = String(typed ?? '').trim();
  if (name === '' || name === recoveringUser) { return null; }
  return `this browser is recovering ${recoveringUser}; a new key here would be added to that account. ` +
         'Leave the account name empty to finish that recovery, or close this browser\'s session first';
}

async function rotateHeld(client, store, params, events) {
  const envelope = await resolveHeld(client, store, params.handle, params, events);
  const r = await store.get(params.handle);
  // V4-364 (F787): a pending key beside a current key that is live is NOT
  // discarded. It was, on "the daemon never committed it", which is only "has
  // not yet": the ROTATE of the attempt that staged it may still be on its
  // way -- that attempt gave up, the daemon's session lives on for its idle
  // timeout, and a stalled connection delivers what it holds when it clears.
  // Discarded here and committed a moment later, it was the only copy of the
  // live key. So this rotation offers THAT key again and makes none:
  // whichever ROTATE the daemon takes, it ends on a key this store holds.
  // And since that key may become live without this attempt's doing, this
  // attempt discards it on no failure; only an ACK promotes it.
  const reoffer = Boolean(r.pending);
  let next;
  if (reoffer) {
    next = { envelope: r.pending, publicImage: null };
    events('offering the key an earlier rotation staged again; no new key is made');
  } else {
    next = client.rotateIdentity(params.passphrase, params.handle, envelope);
    await store.stagePending(params.handle, next.envelope);   // durable BEFORE ROTATE leaves
  }
  // The login that will carry ROTATE is also the first time the passphrase
  // meets the current key. If it fails there is no session, so ROTATE cannot
  // have left and the daemon cannot hold the new key: the staged key is
  // discarded on that proof (V4-159, F235). It used to stay, and every later
  // login resolved an "interrupted rotation" that had never been sent -- after
  // nothing worse than a mistyped passphrase. Once there IS a session the rule
  // below applies instead: no ACK proves nothing, and the key stays.
  let s;
  try {
    s = await client.login({ ...params, envelope, keepForRotate: true });
  } catch (e) {
    if (reoffer) {
      // F787: this is the very case -- the session is refused BECAUSE the
      // earlier ROTATE has arrived. The key stays; the next login promotes it.
      events('no session was opened; the key an earlier rotation staged is kept pending');
      throw e;
    }
    try { await store.discardPending(params.handle); } catch { /* it stays pending; the next login resolves it */ }
    events('no session was opened, so the new key was never sent; it is not kept');
    throw e;
  }
  // The daemon accepted the current key here too (F411): a mark that an
  // earlier login could not clear is cleared by this one.
  await confirmQuietly(store, params.handle);
  try {
    await s.rotate(next.envelope, params.passphrase);
  } catch (e) {
    await s.close();
    // A ROTATE that never left this page (the socket closed before it could
    // be sent, or the module could not build it) cannot have been committed:
    // the staged key goes, as when no session was opened (V4-281, F460).
    // It stayed, and every later login ran the interrupted-rotation probe.
    if (e && e.notSent === true && reoffer) {
      events('the rotation was never sent; the key an earlier rotation staged is kept pending');
      throw e;
    }
    if (e && e.notSent === true) {
      try { await store.discardPending(params.handle); } catch { /* it stays pending; the next login resolves it */ }
      events('the rotation was never sent, so the new key is not kept');
      throw e;
    }
    // No ACK is not proof that nothing happened: the daemon may have committed
    // and failed to answer. The pending key STAYS; the next login resolves it.
    events('the rotation was not acknowledged; the new key is kept pending');
    throw e;
  }
  await s.close();
  await store.promote(params.handle, next.envelope);
  events('rotated; the old key no longer authenticates');
  return next.publicImage;   // null when the key was one an earlier rotation staged (F787)
}
