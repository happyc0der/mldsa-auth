// V4-293: the browser PAGES (web/pages/*.mjs) under node, each loaded fresh
// into a small fake DOM, with the site played by a fetch the test answers.
// The pages and web/client/flows.mjs are the real code; the wasm client and
// IndexedDB are stubs (tests/web_pages_stubs/), so what is checked is what a
// page says and does with what it is answered -- the fifty-seventh review's
// findings, F491 to F495. The cryptography and the store's transactions are
// web_flows' and browser_e2e's.
//
//   node web_pages.mjs REPO
import { register } from 'node:module';
import { pathToFileURL } from 'node:url';
register('./web_pages_hooks.mjs', import.meta.url);

const [repo] = process.argv.slice(2);
if (!repo) { console.log('usage: web_pages.mjs REPO'); process.exit(2); }
let fail = 0;
const check = (ok, what) => { console.log(`${ok ? 'PASS' : 'FAIL'}: ${what}`); if (!ok) { fail = 1; } };
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));
const { MemoryStore } = await import(pathToFileURL(`${repo}/web/client/store.mjs`).href);

class El {
  constructor(id) { this.id = id; this.value = ''; this.textContent = ''; this.disabled = false; this.hidden = false; this.dataset = {}; this.listeners = {}; }
  addEventListener(t, f) { (this.listeners[t] ??= []).push(f); }
  async fire(t) { for (const f of this.listeners[t] ?? []) { await f(); } }
}
class Sel extends El {
  constructor(id) { super(id); this.options = []; this.selectedIndex = 0; }
  add(o) { o.parent = this; this.options.push(o); }
  get value() { return this.options[this.selectedIndex]?.value ?? ''; }
  set value(v) { /* the page never sets it */ }
  get selectedOptions() { const o = this.options[this.selectedIndex]; return o ? [o] : []; }
}
globalThis.Option = class { constructor(text, value) { this.text = text; this.value = value; this.dataset = {}; }
  remove() { const p = this.parent; p.options.splice(p.options.indexOf(this), 1); } };
const IDS = { login: [['passphrase', 'go', 'forget', 'status'], ['identity']],
              enroll: [['user', 'invite', 'passphrase', 'meter', 'go', 'status'], []],
              account: [['who', 'recovery-notice', 'recovery-ack', 'passphrase', 'rotate', 'codes', 'logout', 'codelist', 'status'], []],
              recover: [['user', 'code', 'revokeAll', 'go', 'status'], []] };
const json = (status, body) => new Response(typeof body === 'string' ? body : JSON.stringify(body),
                                            { status, headers: { 'Content-Type': 'application/json' } });
let loads = 0;
// One page, loaded fresh. `t` is what the stubs read; `site(url, init)` answers fetch.
async function page(name, t, site) {
  const els = {};
  const [ids, sels] = IDS[name];
  for (const id of ids) { els[id] = new El(id); }
  for (const id of sels) { els[id] = new Sel(id); }
  globalThis.document = { getElementById: (id) => els[id], body: { dataset: {} } };
  globalThis.location = { protocol: 'https:', host: 'site.test', set href(v) { t.navigated = v; } };
  globalThis.__pageTest = t;
  t.sent = [];
  globalThis.fetch = (url, init) => { t.sent.push(`${init?.method ?? 'GET'} ${url}`); return site(url, init); };
  let threw = null;
  try { await import(pathToFileURL(`${repo}/web/pages/${name}.mjs`).href + `?load=${++loads}`); } catch (e) { threw = e; }
  return { els, threw };
}
const sess = () => json(200, { state: 'ab'.repeat(16), serverId: 'authd', serverPub: '010203' });
const listeners = (el) => (el.listeners.click ?? []).length;

try {
  // --- F491: the account page's /api/me has a deadline ------------------------
  {
    // The pages wait 30 s for the site (F461); the test shortens the deadline
    // itself, so a request that never ends is given up on in 200 ms.
    const realTimeout = AbortSignal.timeout;
    AbortSignal.timeout = () => realTimeout.call(AbortSignal, 200);
    const t = { store: new MemoryStore(), client: {} };
    const never = (url, init) => new Promise((_, reject) => {
      init?.signal?.addEventListener('abort', () => reject(init.signal.reason));
    });
    const p = page('account', t, never);
    const done = await Promise.race([p.then(() => 'loaded'), tick(3000).then(() => 'hung')]);
    AbortSignal.timeout = realTimeout;
    const { els } = done === 'loaded' ? await p : { els: null };
    check(done === 'loaded' && listeners(els.logout) === 1 && listeners(els.rotate) === 1 &&
          /could not be reached/.test(els.who.textContent) && document.body.dataset.ready === '1',
          `account: /api/me never answering is given up on, the page says so and its buttons work (${done}; ` +
          `${els ? JSON.stringify(els.who.textContent) : ''}) (F491)`);
    const ok = await page('account', { store: new MemoryStore(), client: {} },
                          (url) => url === '/api/me' ? json(200, { user: 'alice', handle: 'h1' }) : json(200, {}));
    check(ok.els.who.textContent === 'Logged in as alice (h1)', 'account: a site that answers is shown as it answered (the control)');
  }

  // --- F492: the recover page starts the client before a code is spent --------
  {
    const t = { noStorage: true, store: null, client: {} };
    const { els, threw } = await page('recover', t, () => json(200, { recovering: true }));
    els.user.value = 'alice'; els.code.value = 'ABCD-EFGH-JKLM-NPQR';
    await els.go.fire('click');
    check(threw !== null && /could not start/.test(els.status.textContent) && listeners(els.go) === 0 &&
          !t.sent.some((s) => s.includes('/api/recover')) && t.navigated === undefined,
          `recover: with the browser's storage blocked the page says it cannot start, and no code is sent (${t.sent.join(', ') || 'nothing sent'}) (F492)`);
    const t2 = { store: new MemoryStore(), client: {} };
    const ok = await page('recover', t2, () => json(200, { recovering: true }));
    ok.els.user.value = 'alice'; ok.els.code.value = 'ABCD-EFGH-JKLM-NPQR';
    await ok.els.go.fire('click');
    check(t2.sent.includes('POST /api/recover') && t2.navigated === '/enroll.html',
          'recover: with storage, the code is sent and the page goes on to enroll (the control)');
  }

  // --- F493: a recovery the site did not confirm may have spent the code -------
  for (const [label, answer, expect] of [
    ['a 503', () => json(503, { error: 'unavailable' }), /may have been used up anyway/],
    ['no answer', () => Promise.reject(new TypeError('fetch failed')), /may have been used up anyway/],
    ['a refusal (403)', () => json(403, { error: 'recover-failed' }), /^recover-failed$/],
  ]) {
    const t = { store: new MemoryStore(), client: {} };
    const { els } = await page('recover', t, (url) => url === '/api/recover' ? answer() : json(200, {}));
    els.user.value = 'alice'; els.code.value = 'ABCD-EFGH-JKLM-NPQR';
    await els.go.fire('click');
    check(expect.test(els.status.textContent) && els.code.value === '',
          `recover: ${label} is reported as ${label.startsWith('a refusal') ? 'the site\'s refusal (the control)' : 'a code that may be spent'} ` +
          `(${JSON.stringify(els.status.textContent)}) (F493)`);
  }

  // --- F494: a login that confirms a key says so in the list -------------------
  {
    const store = new MemoryStore();
    await store.create({ handle: 'h1', serverId: 'authd', serverPub: new Uint8Array([1, 2, 3]), envelope: new Uint8Array([9]), unconfirmed: true });
    const t = { store, client: { login: async () => ({ code: new Uint8Array(32), close: async () => {} }) } };
    const { els } = await page('login', t, (url) => url === '/api/session' ? sess() : json(200, { user: 'alice', handle: 'h1' }));
    const before = [els.identity.options[0].text, els.forget.hidden];
    els.passphrase.value = 'correct horse battery staple';
    await els.go.fire('click');
    const opt = els.identity.options[0];
    check(before[0] === 'h1 (enrollment not confirmed)' && before[1] === false &&
          (await store.get('h1')).unconfirmed === false && opt.text === 'h1' && opt.dataset.unconfirmed === undefined &&
          els.forget.hidden === true && /^Logged in as alice/.test(els.status.textContent),
          `login: a login that confirms the key drops "not confirmed" and the offer to forget it (${JSON.stringify(opt.text)}, forget hidden ${els.forget.hidden}) (F494)`);
  }

  // --- F495: an unacknowledged rotation says what the flow knows ---------------
  {
    const store = new MemoryStore();
    await store.create({ handle: 'h1', serverId: 'authd', serverPub: new Uint8Array([1, 2, 3]), envelope: new Uint8Array([9]) });
    const t = { store, client: {
      newIdentity: () => ({ envelope: new Uint8Array([7]), publicImage: new Uint8Array([8]), handle: 'h1' }),
      rotateIdentity: () => ({ envelope: new Uint8Array([7]), publicImage: new Uint8Array([8]), handle: 'h1' }),
      login: async () => ({ code: new Uint8Array(32), close: async () => {},
                            rotate: async () => { throw new Error('timed out waiting for the daemon'); } }) } };
    const site = (url) => url === '/api/me' ? json(200, { user: 'alice', handle: 'h1' })
      : url === '/api/session' ? sess() : url === '/api/recovery-codes' ? json(200, {}) : json(200, {});
    const prevLocks = globalThis.navigator;
    Object.defineProperty(globalThis, 'navigator', { value: { locks: { request: (n, f) => f() } }, configurable: true });
    const { els } = await page('account', t, site);
    els.passphrase.value = 'correct horse battery staple';
    await els.rotate.fire('click');
    check(/timed out waiting for the daemon/.test(els.status.textContent) &&
          /the new key is kept pending/.test(els.status.textContent) && (await store.get('h1')).pending !== null,
          `account: a rotation sent and not acknowledged says the new key is kept pending (${JSON.stringify(els.status.textContent)}) (F495)`);
    // F302's rule, for the codes: a 2xx without them is no answer.
    await store.discardPending('h1');
    els.passphrase.value = 'correct horse battery staple';
    await els.codes.fire('click');
    check(/did not answer with the codes, and they may have been issued anyway/.test(els.status.textContent),
          `account: new codes answered 200 with no codes say they may have been issued (${JSON.stringify(els.status.textContent)}) (V4-293)`);
    Object.defineProperty(globalThis, 'navigator', { value: prevLocks, configurable: true });
  }

  // --- F904: browser passphrase NFC normalization and legacy NFD fallback ----
  {
    const nfd = 'Zu\u0308rich-cafe\u0301-99';
    const nfc = nfd.normalize('NFC');
    const seen = [];
    const t = { store: new MemoryStore(), client: {
      checkPassphrase: (p) => { seen.push(['check', p]); return { ok: true, verdict: 0, bits: 80, codePoints: p.length, reasons: 0 }; },
      checkServerPin: () => {},
      newIdentity: (p) => { seen.push(['new', p]); return { handle: 'hnfc', envelope: new Uint8Array([1]), publicImage: new Uint8Array([2]) }; },
    } };
    const prevLocks = globalThis.navigator;
    Object.defineProperty(globalThis, 'navigator', { value: { locks: { request: (n, f) => f() } }, configurable: true });
    const site = (url) => url === '/api/session' ? sess()
      : url === '/api/signup' ? json(200, {})
      : url === '/api/enroll' ? json(200, { user: 'alice', handle: 'hnfc' })
      : json(200, {});
    const { els } = await page('enroll', t, site);
    els.user.value = 'alice'; els.invite.value = 'inv1'; els.passphrase.value = nfd;
    await els.passphrase.fire('input');
    await els.go.fire('click');
    check(seen.length >= 3 && seen.every(([, p]) => p === nfc) && /^Enrolled alice/.test(els.status.textContent),
          `enroll: NFD passphrase normalized to NFC for policy check and sealing (${seen.map(([k, p]) => `${k}=${p === nfc ? 'NFC' : 'raw'}`).join(', ')}) (F904)`);

    const lstore = new MemoryStore();
    await lstore.create({ handle: 'hleg', serverId: 'authd', serverPub: new Uint8Array([1, 2, 3]), envelope: new Uint8Array([9]) });
    const tries = [];
    const lt = { store: lstore, client: { login: async (p) => {
      tries.push(p.passphrase === nfc ? 'NFC' : p.passphrase === nfd ? 'NFD' : 'other');
      if (p.passphrase === nfc) {
        throw Object.assign(new Error('decryption-failed'), { name: 'AuthdError', statusName: 'decryption-failed', framesSent: 0 });
      }
      return { code: new Uint8Array(32), close: async () => {} };
    } } };
    const lp = await page('login', lt, (url) => url === '/api/session' ? sess() : json(200, { user: 'alice', handle: 'hleg' }));
    lp.els.passphrase.value = nfd;
    await lp.els.go.fire('click');
    check(tries.join(',') === 'NFC,NFD' && /^Logged in as alice/.test(lp.els.status.textContent),
          `login: tries NFC first and falls back to raw NFD for legacy envelopes (${tries.join(',')}) (F904)`);

    // events.length = 0 on retry and negative guard when framesSent > 0.
    const gstore = new MemoryStore();
    await gstore.create({ handle: 'hg', serverId: 'authd', serverPub: new Uint8Array([1, 2, 3]), envelope: new Uint8Array([9]) });
    let gtries = 0;
    const gt = { store: gstore, client: { login: async () => {
      gtries++;
      throw Object.assign(new Error('decryption-failed'), { name: 'AuthdError', statusName: 'decryption-failed', framesSent: 1 });
    } } };
    const gp = await page('login', gt, (url) => url === '/api/session' ? sess() : json(200, { user: 'alice', handle: 'hg' }));
    gp.els.passphrase.value = nfd;
    await gp.els.go.fire('click');
    check(gtries === 1 && /decryption-failed/.test(gp.els.status.textContent),
          `login: does not retry raw NFD when framesSent > 0 (${gtries}) (F904)`);

    // account.mjs rotate & codes NFD fallback.
    const astore = new MemoryStore();
    await astore.create({ handle: 'ha', serverId: 'authd', serverPub: new Uint8Array([1, 2, 3]), envelope: new Uint8Array([9]) });
    const rtries = [];
    const ctries = [];
    let codeCall = 0;
    const at = { store: astore, client: {
      rotateIdentity: (p) => {
        rtries.push(p === nfc ? 'NFC' : p === nfd ? 'NFD' : 'other');
        if (p === nfc) {
          throw Object.assign(new Error('decryption-failed'), { name: 'AuthdError', statusName: 'decryption-failed', framesSent: 0 });
        }
        return { envelope: new Uint8Array([7]), publicImage: new Uint8Array([8]), handle: 'ha' };
      },
      login: async (p) => {
        codeCall++;
        if (codeCall > 1) {
          ctries.push(p.passphrase === nfc ? 'NFC' : p.passphrase === nfd ? 'NFD' : 'other');
          if (p.passphrase === nfc) {
            throw Object.assign(new Error('decryption-failed'), { name: 'AuthdError', statusName: 'decryption-failed', framesSent: 0 });
          }
        }
        return { code: new Uint8Array(32), close: async () => {}, rotate: async () => {} };
      },
    } };
    const asite = (url) => url === '/api/me' ? json(200, { user: 'alice', handle: 'ha' })
      : url === '/api/session' ? sess()
      : url === '/api/recovery-codes' ? json(200, { codes: ['AAAA-BBBB-CCCC-DDDD'] })
      : json(200, {});
    const ap = await page('account', at, asite);
    ap.els.passphrase.value = nfd;
    await ap.els.rotate.fire('click');
    const rotOk = rtries.join(',') === 'NFC,NFD' && /^Rotated:/.test(ap.els.status.textContent);
    ap.els.passphrase.value = nfd;
    await ap.els.codes.fire('click');
    const codesOk = ctries.join(',') === 'NFC,NFD' && /AAAA-BBBB-CCCC-DDDD/.test(ap.els.codelist.textContent);
    check(rotOk && codesOk, `account: rotate and codes try NFC first and fall back to raw NFD (rotate=${rtries.join(',')}, codes=${ctries.join(',')}) (F904)`);

    // nfcPassphrase boundary + withNfcFallback onRetry reset.
    const { nfcPassphrase, withNfcFallback } = await import(pathToFileURL(`${repo}/web/pages/common.mjs`).href);
    const huge = 'e\u0301'.repeat(32769);
    const ev = ['stale'];
    await withNfcFallback(nfd, async (p) => {
      if (p === nfc) {
        ev.push('first');
        throw Object.assign(new Error('decryption-failed'), { name: 'AuthdError', statusName: 'decryption-failed', framesSent: 0 });
      }
      ev.push('retry');
    }, () => { ev.length = 0; });
    check(nfcPassphrase(huge) === huge && nfcPassphrase(123) === 123 && ev.join(',') === 'retry',
          `common: nfcPassphrase caps length/type and withNfcFallback runs onRetry before fallback (${ev.join(',')}) (F904)`);
    Object.defineProperty(globalThis, 'navigator', { value: prevLocks, configurable: true });
  }

  // --- F453: recentRecovery notice, ack, logout clear, and revokeAll --------
  {
    const at = '2026-12-25T12:00:00.000Z';
    const { els } = await page('account', { store: new MemoryStore(), client: {} }, (url) =>
      url === '/api/me' ? json(200, { user: 'alice', handle: 'h1', recentRecovery: { at, revokedAll: false } })
      : url === '/api/recovery-ack' ? json(200, { ok: true })
      : json(200, {}));
    check(/recovery code was used/.test(els['recovery-notice'].textContent) && els['recovery-ack'].hidden === false,
          `account: shows recentRecovery alert and Dismiss button (F453)`);
    await els['recovery-ack'].fire('click');
    check(els['recovery-notice'].textContent === '' && els['recovery-ack'].hidden === true,
          'account: Dismiss posts /api/recovery-ack and clears notice (F453)');

    const l = await page('account', { store: new MemoryStore(), client: {} }, (url) =>
      url === '/api/me' ? json(200, { user: 'alice', handle: 'h1', recentRecovery: { at, revokedAll: true } })
      : json(200, { ok: true }));
    check(/existing devices were revoked/.test(l.els['recovery-notice'].textContent) && l.els['recovery-ack'].hidden === false,
          'account: revokedAll=true notice mentions revoked devices (F453)');
    await l.els.logout.fire('click');
    check(l.els['recovery-notice'].textContent === '' && l.els['recovery-ack'].hidden === true,
          'account: logout clears recovery notice and hides Dismiss (F453, F265)');

    let sentBody = null;
    const r = await page('recover', { store: new MemoryStore(), client: {} }, (url, init) => {
      if (url === '/api/recover') { sentBody = JSON.parse(init.body); }
      return json(200, { user: 'alice' });
    });
    r.els.user.value = 'alice'; r.els.code.value = 'ABCD-EFGH-JKLM-NPQR';
    r.els.revokeAll.checked = true;
    await r.els.go.fire('click');
    check(sentBody?.revokeAll === true, `recover: sends revokeAll boolean when checked (${JSON.stringify(sentBody)}) (F453)`);
  }
} catch (e) {
  check(false, `unexpected: ${e.stack || e}`);
}
console.log(fail ? '\nFAILED' : '\nAll checks passed');
process.exit(fail);
