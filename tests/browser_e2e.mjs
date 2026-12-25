// V4-13c: the browser client in a REAL browser, end to end.
//
//   node browser_e2e.mjs FIXTURE MODULE_DIR [BROWSER]
//
// Three real processes: the daemon (tests/authd_wasm_fixture, in-process
// assembly, WebSocket on loopback TCP), the reference site
// (examples/site-node/server.mjs, which proxies /authd/v1 to it as Caddy does
// in production), and a headless Chromium driven over the DevTools protocol
// (tests/browser/cdp.mjs). The pages, the transport, the store and the wasm
// module are the SAME files a deployment serves.
//
// Each property the step claims, observed from outside the page:
//   hand-off     the login code reaches the site in a POST BODY and in no URL
//                the browser ever requests; the token never reaches the page
//   CSP          an injected inline script does not run, and the violation
//                is reported; the header allows wasm and nothing looser
//   storage      the IndexedDB store's transactions under the .ek.next rule:
//                a lost ACK completed on the next login, a stale pending key
//                left alone by login
//   phishing     a device whose pinned server key is not the daemon's is refused
//   recovery     a fresh browser profile enrolls with a recovery code
//   policy       enrollment under a weak passphrase is refused inside wasm
//   at rest      (V4-27, CLAIMS D10) no key the browser held, and not the
//                passphrase, is anywhere in either profile on disk -- read
//                back by $MLDSA_KEY_SCAN (tests/envelope_key_scan.c), after a
//                canary written into IndexedDB proves the scan sees it
// and it measures Argon2id and a login IN the browser, next to V4-2 S6.
import { spawn, spawnSync } from 'node:child_process';
import http from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { join, resolve } from 'node:path';
import { Browser, findBrowser } from './browser/cdp.mjs';

const [fixturePath, moduleDir, browserArg] = process.argv.slice(2);
const browserPath = browserArg || findBrowser();
if (!fixturePath || !moduleDir) { console.log('usage: browser_e2e.mjs FIXTURE MODULE_DIR [BROWSER]'); process.exit(2); }
if (!browserPath) { console.log('FAIL: no Chromium-family browser found (set MLDSA_BROWSER)'); process.exit(1); }
const extra = (process.env.MLDSA_BROWSER_ARGS || '').split(' ').filter(Boolean);

let fail = 0;
const check = (ok, what) => { console.log(`${ok ? 'PASS' : 'FAIL'}: ${what}`); if (!ok) fail = 1; };
const PASS = 'correct horse battery staple';
const INVITE = 'reference-invite';

// ---- at rest (V4-27): the helper, and what it is handed ----
// The envelopes, the passphrase and the canary go to a directory of the
// test's own, never into a profile that is about to be scanned.
const KEY_SCAN = process.env.MLDSA_KEY_SCAN;
check(!!KEY_SCAN && existsSync(KEY_SCAN), `at rest: the profile scan's helper is named and exists (MLDSA_KEY_SCAN=${KEY_SCAN})`);
const work = mkdtempSync(join(tmpdir(), 'mldsa-e2e-'));
writeFileSync(join(work, 'pass'), PASS);
let nfile = 0;
const hexFile = (hex) => { const f = join(work, `n${nfile++}.hex`); writeFileSync(f, hex); return f; };
// Runs the helper; its last line is "found N of M windows; scanned F files, B bytes; ...".
function scan(args) {
  const r = spawnSync(KEY_SCAN, args, { encoding: 'utf8', timeout: 120000 });
  const m = /found (\d+) of (\d+) windows; scanned (\d+) files, (\d+) bytes/.exec(r.stdout || '');
  if (r.status !== 0 || !m) { console.log(`  (scan failed: exit ${r.status}; ${(r.stderr || '').trim()})`); return null; }
  const hits = r.stdout.split('\n').filter((l) => l.startsWith('hit:'));
  if (hits.length) { console.log(hits.slice(0, 3).map((l) => `  (${l})`).join('\n')); }
  return { found: +m[1], of: +m[2], files: +m[3], bytes: +m[4] };
}
const toHex = (a) => Buffer.from(a).toString('hex');
// 4,032 random bytes -- an ML-DSA-65 secret key's length -- put into the
// page origin's IndexedDB the way the store puts an envelope (a Uint8Array
// value), in a database of its own. Written at a profile's first page, so
// it is at least as old as anything the scan looks for.
const writeCanary = (b) => b.eval(`(async () => {
  const bytes = crypto.getRandomValues(new Uint8Array(4032));
  const db = await new Promise((res, rej) => { const q = indexedDB.open('mldsa-canary', 1);
    q.onupgradeneeded = () => q.result.createObjectStore('c'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise((res, rej) => { const tx = db.transaction('c', 'readwrite'); tx.objectStore('c').put(bytes, 1);
    tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
  db.close();
  return Array.from(bytes, (x) => x.toString(16).padStart(2, '0')).join('');
})()`);

const fx = spawn(fixturePath, ['300'], { stdio: ['ignore', 'pipe', 'inherit'] });
const info = await new Promise((res, rej) => {
  let buf = '';
  fx.stdout.on('data', (d) => { buf += d; const nl = buf.indexOf('\n'); if (nl >= 0) { res(JSON.parse(buf.slice(0, nl))); } });
  fx.on('exit', (c) => rej(new Error(`fixture exited ${c}`)));
  setTimeout(() => rej(new Error('fixture never became ready')), 20000);
});

// Whatever ends this process before its own teardown -- a site that cannot
// start, an import that fails -- the fixture goes with it (F289).
process.on('exit', () => { try { fx.kill('SIGTERM'); } catch { /* already gone */ } });
const { startSite, CSP } = await import(pathToFileURL(resolve('examples/site-node/server.mjs')).href);
const site = await startSite({ authdSite: info.site, authdWs: `127.0.0.1:${info.ws_port}`, serverId: info.server_id,
                               serverPub: Buffer.from(info.server_pub, 'hex'), moduleDir, invite: INVITE });
const origin = `http://127.0.0.1:${site.port}`;
console.log(`browser: ${browserPath}`);

// Everything the browser requests, and every POST body it sends.
const requests = [];
const watch = (b) => b.on((method, p) => {
  if (method === 'Network.requestWillBeSent') { requests.push({ url: p.request.url, method: p.request.method, body: p.request.postData ?? '' }); }
});

// Fills the page's fields and clicks, then waits for data-result.
// `first` (optional) is script run in the page before the click.
async function act(b, page, fields, button = 'go', first = '') {
  await b.navigate(`${origin}/${page}`);
  await b.waitFor("document.body.dataset.ready === '1'", `${page} ready`);
  await b.eval(`(() => { delete document.body.dataset.result; ${first} ${Object.entries(fields).map(([k, v]) =>
    `document.getElementById(${JSON.stringify(k)}).value = ${JSON.stringify(v)};`).join(' ')}
    document.getElementById(${JSON.stringify(button)}).click(); })()`);
  await b.waitFor('!!document.body.dataset.result', `${page} result`, 60000);
  return { result: await b.eval('document.body.dataset.result'), status: await b.eval("document.getElementById('status').textContent") };
}
// Runs `body` (an async function's source) in the page with the page's own modules.
const inPage = (b, body) => b.eval(`(async () => {
  const { AuthdClient } = await import('/client/authd-client.mjs');
  const { IdentityStore } = await import('/client/store.mjs');
  const { default: createMldsaClient } = await import('/module/mldsa_client.mjs');
  const client = await AuthdClient.load(createMldsaClient);
  const store = await IdentityStore.open();
  const sess = await (await fetch('/api/session')).json();
  const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
  const params = (handle) => ({ url: 'ws://' + location.host + '/authd/v1?state=' + sess.state, serverId: sess.serverId,
                                serverPub: hex(sess.serverPub), handle, passphrase: ${JSON.stringify(PASS)} });
  ${body}
})()`);

let b = null, b2 = null;
try {
  b = await Browser.launch(browserPath, extra);
  await b.send('Network.enable');
  watch(b);
  console.log(`  ${await b.eval('navigator.userAgent')}`);

  // ---- enrollment, and the policy ----
  let r = await act(b, 'enroll.html', { user: 'alice', invite: INVITE, passphrase: 'password1234' });
  check(r.result.startsWith('error') && /refused by the policy/.test(r.status),
        'policy: enrollment under a common passphrase is refused inside wasm');
  // F386: and nothing was asked of the site. The page used to sign up first,
  // so the refused passphrase left the invitation spent on this session.
  const afterRefusal = await b.eval("fetch('/api/session').then((x) => x.json()).then((j) => j.signupUser)");
  check(afterRefusal === null, `policy: a passphrase the policy refuses is refused before the site is asked to sign anyone up (${afterRefusal}) (F386)`);
  // F384: a DevTools command that is never answered ends at its own deadline.
  { let stuck = null;
    try { await b.send('Runtime.evaluate', { expression: 'new Promise(() => {})', awaitPromise: true }, 500); }
    catch (e) { stuck = e.message; }
    check(/Runtime\.evaluate was not answered in 500 ms/.test(stuck ?? ''), `cdp: a command the page never answers is given up on, by name (${stuck}) (F384)`); }
  const canary1 = await writeCanary(b);
  r = await act(b, 'enroll.html', { user: 'alice', invite: INVITE, passphrase: PASS });
  check(r.result === 'ok' && /Enrolled alice/.test(r.status), `enroll: a key made in the browser is enrolled (${r.status})`);
  const handle = await inPage(b, 'return (await store.list())[0].handle;');
  // F220 (V4-138): the page stores the key before the site is asked, and a
  // key the site then refused stayed in IndexedDB: the login page offered it
  // beside the real one, and the daemon had never seen it. The name is taken,
  // so the site answers 403.
  r = await act(b, 'enroll.html', { user: 'alice', invite: INVITE, passphrase: PASS });
  const kept = await inPage(b, 'return (await store.list()).map((x) => [x.handle, x.unconfirmed]);');
  check(r.result.startsWith('error') && /user-exists/.test(r.status), `enroll: a taken name is refused (the canary) (${r.status})`);
  check(kept.length === 1 && kept[0][0] === handle && kept[0][1] === false,
        `enroll: a key the site refused is not left in the browser, and the enrolled one is confirmed (${JSON.stringify(kept.map((k) => k[1]))}) (F220)`);
  // No answer is not a refusal: the daemon may have enrolled the key and the
  // answer been lost, so the key stays, marked, and the login page says which
  // one it is. The 503 is the site's own answer for a daemon it cannot reach,
  // given here by the page's fetch so the daemon is not disturbed.
  r = await act(b, 'enroll.html', { user: 'bob', invite: INVITE, passphrase: PASS }, 'go',
    `const f = window.fetch; window.fetch = (u, o) => (String(u).endsWith('/api/enroll')
       ? Promise.resolve(new Response('{"error":"unavailable"}', { status: 503 })) : f(u, o));`);
  const unsure = await inPage(b, 'return (await store.list()).filter((x) => x.unconfirmed === true).map((x) => x.handle);');
  check(r.result.startsWith('error') && /did not confirm/.test(r.status) && unsure.length === 1 && r.status.includes(unsure[0]),
        `enroll: a key the site did not answer for is kept, marked, and the page names it (${unsure.length} kept; ${r.status}) (F220)`);
  await b.navigate(`${origin}/login.html`);
  await b.waitFor("document.body.dataset.ready === '1'", 'login.html ready');
  const offered = await b.eval("Array.from(document.getElementById('identity').options, (o) => [o.value, o.text])");
  check(offered.length === 2 && offered[0][0] === handle && offered[0][1] === handle &&
        offered[1][0] === unsure[0] && /not confirmed/.test(offered[1][1]),
        `login: the confirmed key is offered first, and the other says it was never confirmed (${JSON.stringify(offered.map((o) => o[1].replace(/^\S+ ?/, '')))}) (F220)`);
  // V4-140: the page can forget a key the site never confirmed -- only such
  // a key, and only when asked twice.
  const forgetState = () => b.eval(`(() => { const f = document.getElementById('forget');
    return [f.hidden, f.textContent, document.getElementById('status').textContent]; })()`);
  const stored = () => inPage(b, 'return (await store.list()).map((x) => x.handle);');
  const hiddenForConfirmed = (await forgetState())[0];
  await b.eval(`(() => { const l = document.getElementById('identity'); l.value = ${JSON.stringify(unsure[0] ?? '')};
    l.dispatchEvent(new Event('change')); })()`);
  check(hiddenForConfirmed === true && (await forgetState())[0] === false,
        'forget: the button is offered for the unconfirmed key and not for the confirmed one (V4-140)');
  await b.eval("document.getElementById('forget').click()");
  await b.waitFor("document.getElementById('forget').dataset.armed === '1' || !!document.body.dataset.result", 'forget pressed once');
  const asked = await forgetState();
  check((await stored()).length === 2 && /recovery code/.test(asked[2]) && asked[1] !== 'Forget this key',
        `forget: the first press removes nothing and says what would be lost (${asked[1]}) (V4-140)`);
  // F385: the second click of a double click is not a second decision.
  await b.eval("delete document.body.dataset.result; document.getElementById('forget').click()");
  await new Promise((res) => setTimeout(res, 300));
  const afterDouble = await inPage(b, 'return (await store.list()).length;');
  check(afterDouble === 2 && (await b.eval('document.body.dataset.result ?? null')) === null,
        `forget: a second press right after the first removes nothing (${afterDouble} keys) (F385)`);
  await new Promise((res) => setTimeout(res, 900));
  await b.eval("delete document.body.dataset.result; document.getElementById('forget').click()");
  await b.waitFor('!!document.body.dataset.result', 'forget result');
  const left = await stored();
  const options = await b.eval("Array.from(document.getElementById('identity').options, (o) => o.value)");
  check(left.length === 1 && left[0] === handle && options.length === 1 && options[0] === handle && (await forgetState())[0] === true,
        `forget: the second press removes that key alone, from IndexedDB and from the list (${left.length} left) (V4-140)`);
  // Every key this profile's store holds, as the test sees each one appear.
  const envOf = async (br, h) => toHex(await inPage(br, `return Array.from((await store.get(${JSON.stringify(h)})).envelope);`));
  const held = [['the enrolled key', await envOf(b, handle)]];

  // ---- login and the hand-off ----
  requests.length = 0;
  r = await act(b, 'login.html', { passphrase: PASS });
  check(r.result === 'ok' && /Logged in as alice/.test(r.status), `login: ${r.status}`);

  // V4-162 (F237): a double click. Nothing stopped a handler from running
  // twice at once. The second run asked the site for a new state, which
  // replaced the one the first run's login code was bound to, and read a
  // passphrase field the first had already emptied: the first failed at the
  // site, the second at the key, and a correct login was reported as refused.
  // Each button now runs one action at a time.
  { await b.navigate(`${origin}/login.html`);
    await b.waitFor("document.body.dataset.ready === '1'", 'login.html ready');
    await b.eval(`(() => { delete document.body.dataset.result; window.__results = [];
      new MutationObserver(() => { if (document.body.dataset.result) { window.__results.push(document.body.dataset.result); } })
        .observe(document.body, { attributes: true, attributeFilter: ['data-result'] });
      document.getElementById('passphrase').value = ${JSON.stringify(PASS)};
      const go = document.getElementById('go'); go.click(); go.click(); })()`);
    await b.waitFor('!!document.body.dataset.result', 'a result after a double click', 60000);
    await new Promise((res) => setTimeout(res, 3000));     // room for a second run to report, if there is one
    const results = await b.eval('JSON.stringify(window.__results)');
    const status = await b.eval("document.getElementById('status').textContent");
    const me = await b.eval("fetch('/api/me').then((x) => x.status)");
    check(results === '["ok"]' && /Logged in as alice/.test(status) && me === 200,
          `double click: "Log in" pressed twice runs one login, and it succeeds (${results}; ${status}; /api/me ${me}) (F237)`);
    check(await b.eval("document.getElementById('go').disabled") === false,
          'double click: the button is usable again afterwards (F237)'); }
  // ... the passphrase is emptied even when the action fails before it is
  // used (here the site cannot be reached for a state), and an action that
  // throws is REPORTED: "Log out" had no catch, so a logout that failed left
  // the page silent, which reads as having logged out.
  { const STUB = (path) => `const f = window.fetch; window.fetch = (u, ...a) => (String(u).includes('${path}')
      ? Promise.reject(new Error('the site is unreachable')) : f(u, ...a));`;
    r = await act(b, 'login.html', { passphrase: PASS }, 'go', STUB('/api/session'));
    const left = await b.eval("document.getElementById('passphrase').value");
    check(/^error: the site is unreachable/.test(r.result) && left === '',
          `early failure: a login that could not reach the site reports it and leaves no passphrase in the field (${r.result}; ${left.length} characters left) (F237)`);
    // V4-190, F268: the site ANSWERS, and not with a session. session() read
    // the body as JSON whatever the status: a proxy's 502 page gave the
    // visitor a JSON parse error, and a JSON refusal gave them "Cannot read
    // properties of undefined", from deep inside the login that followed.
    { const ANSWER = (status, type, body) => `const f = window.fetch; window.fetch = (u, ...a) => (String(u).includes('/api/session')
        ? Promise.resolve(new Response(${JSON.stringify(body)}, { status: ${status}, headers: { 'Content-Type': '${type}' } })) : f(u, ...a));`;
      for (const [what, stub, wants] of [
        ['a proxy\'s 502 page', ANSWER(502, 'text/html', '<html><body>Bad Gateway</body></html>'), /^error: the site did not answer \(HTTP 502\)/],
        ['a JSON refusal', ANSWER(403, 'application/json', '{"error":"cross-site request refused"}'), /^error: the site refused: cross-site request refused/],
        ['a 200 that is not a session', ANSWER(200, 'application/json', '{"hello":1}'), /^error: the site did not answer with a session/] ]) {
        r = await act(b, 'login.html', { passphrase: PASS }, 'go', stub);
        const leftNow = await b.eval("document.getElementById('passphrase').value");
        check(wants.test(r.result) && leftNow === '',
              `early failure: /api/session answering ${what} is reported as that (${r.result.slice(0, 110)}) (F268)`);
      } }
    // F302: a POST answered 200 with something that is not the site's JSON --
    // a front end's catch-all page -- is not the site's answer. post() read it
    // as an empty object: "Logged in as undefined", reported as a success.
    { const PAGE = `const f = window.fetch; window.fetch = (u, ...a) => (String(u).includes('/api/login')
        ? Promise.resolve(new Response('<html><body>We will be back soon</body></html>', { status: 200, headers: { 'Content-Type': 'text/html' } })) : f(u, ...a));`;
      r = await act(b, 'login.html', { passphrase: PASS }, 'go', PAGE);
      check(/^error: the site did not answer as this page expects \(HTTP 200/.test(r.result),
            `early failure: a 200 that is not the site's JSON is not taken as its answer (${r.result.slice(0, 110)}) (F302)`); }
    await b.navigate(`${origin}/account.html`);
    await b.waitFor("document.body.dataset.ready === '1'", 'account.html ready');
    await b.eval(`(() => { delete document.body.dataset.result; ${STUB('/api/logout')} document.getElementById('logout').click(); })()`);
    const said = await Promise.race([
      b.waitFor('!!document.body.dataset.result', 'a result after a failed logout', 6000).then(() => true, () => false),
      new Promise((res) => setTimeout(() => res(false), 7000))]);
    const result = said ? await b.eval('document.body.dataset.result') : '(nothing)';
    check(said && /^error: the site is unreachable/.test(result),
          `failed logout: the page says the logout failed (${result}) (F237)`);
    const still = await b.eval("fetch('/api/me').then((x) => x.status)");
    check(still === 200, `failed logout: and the session is in fact still there (/api/me ${still}) (the control)`); }

  // V4-164 (F240): a page that cannot START says so. Each page's first
  // statement is `await boot()`; if the browser blocks its storage (or the
  // module does not load) that rejected at the top of the module, before any
  // listener was attached: an empty status line, and buttons that do nothing
  // when pressed. Storage is blocked here by a script that runs before the
  // page's own.
  { const { identifier } = await b.send('Page.addScriptToEvaluateOnNewDocument', { source:
      `Object.defineProperty(window, 'indexedDB', { get() { return { open() { throw new DOMException('storage is blocked', 'SecurityError'); } }; } });` });
    for (const page of ['login.html', 'enroll.html', 'account.html']) {
      await b.navigate(`${origin}/${page}`);
      const said = await Promise.race([
        b.waitFor('!!document.body.dataset.result', `${page} to say it could not start`, 8000).then(() => true, () => false),
        new Promise((res) => setTimeout(() => res(false), 9000))]);
      const result = said ? await b.eval('document.body.dataset.result') : '(nothing)';
      const status = await b.eval("document.getElementById('status').textContent");
      check(said && /^error: /.test(result) && /could not start/.test(status) && /storage is blocked/.test(status),
            `start-up failure: ${page} with its storage blocked says it could not start, and why (${result}) (F240)`);
    }
    await b.send('Page.removeScriptToEvaluateOnNewDocument', { identifier });
    r = await act(b, 'login.html', { passphrase: PASS });
    check(r.result === 'ok', `start-up failure: with storage back, the login page works (${r.status}) (the control)`); }
  // V4-76, F144: the passphrase does not stay in the page after it is used, where
  // any script on the origin could read it beside the sealed key.
  { const left = await b.eval("document.getElementById('passphrase').value");
    const ac = await b.eval("document.getElementById('passphrase').getAttribute('autocomplete')");
    check(left === '' && ac === 'off', `login: the passphrase field is empty after the login, autocomplete=${ac} (F144)`); }
  const post = requests.find((q) => q.method === 'POST' && q.url.endsWith('/api/login'));
  const code = post ? JSON.parse(post.body).code : null;
  check(!!code && code.length === 43, 'hand-off: the login code reaches the site in the POST body, base64url');
  check(code && requests.every((q) => !q.url.includes(code)),
        `hand-off: the code appears in none of the ${requests.length} URLs the browser requested`);
  check(await b.eval('document.cookie') === '', 'hand-off: the session cookie is HttpOnly -- invisible to page script');
  const me = await b.eval("fetch('/api/me').then((r) => r.text())");
  check(!/token/i.test(me) && /alice/.test(me), 'hand-off: the site answers who is logged in, and never with the token');

  // V4-133, F216: a link on another site to one of the site's API routes
  // logged the visitor out. Chromium withholds the SameSite=Strict cookie
  // from that navigation; the site minted a new session for it, and the
  // browser stored the new cookie over the logged-in one. `localhost` is
  // another site than 127.0.0.1.
  {
    const evil = http.createServer((q, s) => {
      s.writeHead(200, { 'Content-Type': 'text/html' });
      s.end(`<a id="a" href="${origin}${new URL(q.url, 'http://x').searchParams.get('to')}">a link</a>`);
    });
    await new Promise((r) => evil.listen(0, '127.0.0.1', r));
    const sidOf = async () => (await b.send('Network.getCookies', { urls: [origin] })).cookies.find((c) => c.name === 'sid')?.value;
    for (const to of ['/api/me', '/api/session']) {
      const before = await sidOf();
      await b.navigate(`http://localhost:${evil.address().port}/?to=${to}`);
      await b.eval("document.getElementById('a').click()");
      await b.waitFor(`location.origin === ${JSON.stringify(origin)} && location.pathname === ${JSON.stringify(to)}`, `the link to ${to}`);
      const shown = await b.eval('document.body.innerText');
      const after = await sidOf();
      await b.navigate(`${origin}/login.html`);
      const still = await b.eval("fetch('/api/me').then((r) => String(r.status))");
      check(!!before && after === before && still === '200' && /cross-site request refused/.test(shown),
            `cross-site: a link on another site to ${to} leaves the visitor logged in ` +
            `(cookie ${after === before ? 'kept' : 'REPLACED'}, /api/me then ${still}, the link showed ${JSON.stringify(shown.slice(0, 60))}) (F216)`);
    }
    evil.close();
  }

  // ---- CSP ----
  const hdr = (await fetch(`${origin}/login.html`)).headers.get('content-security-policy');
  check(hdr === CSP && /'wasm-unsafe-eval'/.test(hdr) && !/'unsafe-inline'|'unsafe-eval'/.test(hdr),
        "CSP: 'wasm-unsafe-eval' for the module, and no 'unsafe-inline' or 'unsafe-eval'");
  // Resolves on the violation event itself; the deadline only bounds a
  // browser that never reports one.
  const csp = await b.eval(`new Promise((res) => {
    const done = (violated) => res({ ran: window.__csp_leak === 1, violated });
    document.addEventListener('securitypolicyviolation', () => done(true), { once: true });
    const s = document.createElement('script'); s.textContent = 'window.__csp_leak = 1'; document.body.appendChild(s);
    setTimeout(() => done(false), 5000);
  })`);
  check(!csp.ran && csp.violated, 'CSP: an injected inline script does not run, and the browser reports the violation');
  const xo = await fetch(`${origin}/api/login`, { method: 'POST', headers: { Origin: 'http://evil.example', 'Content-Type': 'application/json' }, body: '{}' });
  check(xo.status === 403, 'site: a POST from another origin is refused');

  // ---- storage: the .ek.next rule on IndexedDB ----
  const stale = await inPage(b, `
    const next = client.newIdentity(${JSON.stringify(PASS)}, ${JSON.stringify(handle)});
    await store.stagePending(${JSON.stringify(handle)}, next.envelope);
    return Array.from(next.envelope);`);
  held.push(['the stale pending key', toHex(stale)]);
  r = await act(b, 'login.html', { passphrase: PASS });
  const afterStale = await inPage(b, `const r = await store.get(${JSON.stringify(handle)}); return r.pending !== null;`);
  check(stale && r.result === 'ok' && /has not been committed/.test(r.status) && afterStale,
        'storage: a stale pending key -- login proves the current key live and leaves the pending one alone');
  await inPage(b, `await store.discardPending(${JSON.stringify(handle)}); return true;`);

  const lost = await inPage(b, `
    const h = ${JSON.stringify(handle)};
    const next = client.newIdentity(${JSON.stringify(PASS)}, h);
    await store.stagePending(h, next.envelope);
    const cur = await store.get(h);
    const s = await client.login({ ...params(h), envelope: cur.envelope, keepForRotate: true });
    await s.rotate(next.envelope, ${JSON.stringify(PASS)});
    await s.close();                         // the ACK arrived, but the page "crashed" before promote()
    return Array.from(next.envelope);`);
  held.push(['the lost-ACK key', toHex(lost)]);
  r = await act(b, 'login.html', { passphrase: PASS });
  const afterLost = await inPage(b, `const r = await store.get(${JSON.stringify(handle)});
    return { pending: r.pending, tail: Array.from(r.envelope.slice(-16)) };`);
  check(r.result === 'ok' && /completed the interrupted rotation/.test(r.status) && afterLost.pending === null &&
        JSON.stringify(afterLost.tail) === JSON.stringify(lost.slice(-16)),
        'storage: a lost ACK -- the next login completes the rotation in ONE IndexedDB transaction');

  // ---- rotation through the account page ----
  r = await act(b, 'account.html', { passphrase: PASS }, 'rotate');
  check(r.result === 'ok' && /Rotated/.test(r.status), `rotate: ${r.status}`);
  held.push(['the account page\'s rotated key', await envOf(b, handle)]);
  r = await act(b, 'login.html', { passphrase: PASS });
  check(r.result === 'ok', 'rotate: the rotated key logs in');

  // ---- V4-136 (F218): one rotation at a time, and the lock is the browser's ----
  // The lock a rotation holds is a Web Lock named for the identity, which the
  // browser shares between every tab of the origin; and two rotations started
  // together on the real IndexedDB store both finish, leaving a key that logs in.
  const lock = await inPage(b, `
    const h = ${JSON.stringify(handle)};
    return store.exclusive(h, async () => {
      const held = (await navigator.locks.query()).held.map((l) => l.name);
      const second = await navigator.locks.request(held[0] ?? 'none', { ifAvailable: true }, async (l) => l !== null);
      return { shared: store.sharedLock, held, second };
    });`);
  check(lock.shared && lock.held.length === 1 && lock.held[0].endsWith(`:${handle}`) && lock.second === false,
        `rotate: the identity's lock is a Web Lock, held, and not available to a second request (${JSON.stringify(lock.held)})`);
  const cas = await inPage(b, `
    const h = ${JSON.stringify(handle)};
    const theirs = client.newIdentity(${JSON.stringify(PASS)}, h), mine = client.newIdentity(${JSON.stringify(PASS)}, h);
    await store.stagePending(h, theirs.envelope);
    const before = JSON.stringify(Array.from((await store.get(h)).envelope));
    let refused = false;
    try { await store.promote(h, mine.envelope); } catch { refused = true; }
    const rec = await store.get(h);
    const same = JSON.stringify(Array.from(rec.envelope)) === before && rec.pending !== null;
    await store.discardPending(h);
    return { refused, same, staged: Array.from(theirs.envelope) };`);
  held.push(['the key staged for the promote check', toHex(cas.staged)]);
  check(cas.refused && cas.same, 'rotate: IndexedDB promotes only the key the caller staged; another is refused and the record is unchanged');
  const both = await inPage(b, `
    const flows = await import('/client/flows.mjs');
    const h = ${JSON.stringify(handle)};
    const one = () => flows.rotate(client, store, params(h)).then(() => 'ok', (e) => e.message);
    const out = await Promise.all([one(), one()]);
    const rec = await store.get(h);
    return { out, pending: rec.pending !== null, env: Array.from(rec.envelope) };`);
  held.push(['the key two rotations at once ended on', toHex(both.env)]);
  r = await act(b, 'login.html', { passphrase: PASS });
  check(both.out.join() === 'ok,ok' && !both.pending && r.result === 'ok',
        `rotate: two rotations started together both finish and the key left logs in (${both.out.join('; ')}; ${r.status})`);

  // ---- timings, in the browser ----
  const t = await inPage(b, `
    let t0 = performance.now(); client.newIdentity(${JSON.stringify(PASS)}, 'd1timing'); const seal = performance.now() - t0;
    const cur = await store.get(${JSON.stringify(handle)});
    t0 = performance.now(); const s = await client.login({ ...params(${JSON.stringify(handle)}), envelope: cur.envelope });
    const login = performance.now() - t0; await s.close();
    return { seal, login };`);
  console.log(`  timings in the browser: Argon2id 3/64 MiB ${t.seal.toFixed(1)} ms (V4-2 S6, Node: 111.5 ms); ` +
              `login round trip ${t.login.toFixed(1)} ms`);
  check(t.seal > 0 && t.login > 0, 'timings: measured in the browser');

  // V4-275 (F441): a page of a later release opening the store at a higher
  // version is not held up by a tab running this code. A database of its
  // own, so the identities above are not touched.
  { const upgrade = await inPage(b, `
      const name = 'mldsa-probe-441';
      const held = await IdentityStore.open(name);
      const r = await new Promise((res) => {
        const q = indexedDB.open(name, 2);
        q.onsuccess = () => { q.result.close(); res('opened'); };
        q.onblocked = () => res('blocked');
        q.onerror = () => res('error');
        setTimeout(() => res('no answer'), 5000);
      });
      // Blocked (the old code): let go here, so the queued open and the
      // delete below can run and this check fails by name, not by timeout.
      if (r !== 'opened') { try { held.db.close(); } catch { /* closed already */ } }
      await new Promise((res) => { const d = indexedDB.deleteDatabase(name); d.onsuccess = d.onerror = d.onblocked = () => res(); });
      return r;`);
    check(upgrade === 'opened',
          `store: a later page opening the store at a higher version is let in by a tab still open on this one (${upgrade}) (F441)`); }

  // ---- recovery codes, then a fresh device recovers ----
  // V4-62: minting codes needs a login, not only the session -- so without the
  // passphrase the page cannot get them, and with it, it can.
  r = await act(b, 'account.html', { passphrase: 'not the passphrase at all' }, 'codes');
  check(r.result !== 'ok' && (await b.eval("document.getElementById('codelist').textContent")) === '',
        'recovery: without the passphrase, a logged-in page cannot mint recovery codes');
  r = await act(b, 'account.html', { passphrase: PASS }, 'codes');
  const codes = (await b.eval("document.getElementById('codelist').textContent")).split('\n').filter(Boolean);
  check(r.result === 'ok' && codes.length === 5, 'recovery: five codes are shown once');

  // V4-187, F265: logging out clears what the page was showing. The codes
  // just minted, and "Logged in as ...", stayed on screen and in the DOM
  // after "Logged out": the account's recovery codes left on a screen whose
  // user believes they have logged out. (Same page, no reload: a reload
  // would hide it.)
  { const meBefore = await b.eval("fetch('/api/me', { cache: 'no-store' }).then((x) => x.status)");
    check(meBefore === 200, `logout: before it, /api/me from the page is 200 (${meBefore}) (the control)`);
    await b.eval(`(() => { delete document.body.dataset.result; document.getElementById('passphrase').value = 'typed and not yet used'; document.getElementById('logout').click(); })()`);
    await b.waitFor('!!document.body.dataset.result', 'a result after logging out', 6000);
    const after = await b.eval(`JSON.stringify({ result: document.body.dataset.result, who: document.getElementById('who').textContent,
                                                 codes: document.getElementById('codelist').textContent,
                                                 left: document.getElementById('passphrase').value.length })`).then(JSON.parse);
    // Asked FROM the page, which is the only place the session cookie is
    // (V4-207, F284). This used to be asked from the test's own process with
    // `document.cookie`, which is empty for an HttpOnly cookie: it would have
    // been 401 whatever the site did, and its value was then thrown away.
    // Every check below read only what the PAGE says; a site that answered
    // the logout 200 and kept the session passed them all.
    const gone = await b.eval("fetch('/api/me', { cache: 'no-store' }).then((x) => x.status)");
    check(after.result === 'ok', `logout: the page reports the logout (${after.result}) (the canary)`);
    check(after.codes === '', `logout: the recovery codes are no longer on the page (${after.codes.split('\n').filter(Boolean).length} still shown) (F265)`);
    check(after.left === 0, `logout: a passphrase typed and not used is not left in its field (${after.left} characters) (F265)`);
    check(!/Logged in as/.test(after.who) && /Not logged in/.test(after.who),
          `logout: the page no longer says who is logged in ("${after.who}") (F265)`);
    await b.eval(`(() => { delete document.body.dataset.result; document.getElementById('passphrase').value = 'anything'; document.getElementById('codes').click(); })()`);
    await b.waitFor('!!document.body.dataset.result', 'a result after asking for codes while logged out', 6000);
    const again = await b.eval(`JSON.stringify({ result: document.body.dataset.result, msg: document.getElementById('status')?.textContent ?? '' })`).then(JSON.parse);
    check(again.result !== 'ok' && /log in first/.test(again.msg),
          `logout: the page's other buttons then say to log in first (${again.result}: ${again.msg}) (F265)`);
    check(gone === 401, `logout: and the SITE no longer knows the session: /api/me from the page is 401 (${gone}) (F284)`);
    r = await act(b, 'login.html', { passphrase: PASS });
    check(r.result === 'ok', 'logout: and the device logs in again (the rest of this test needs the session)'); }

  // V4-266 (F410): the account page with a LIVE session, when what answers
  // /api/me is not the site. The request is answered here, by the DevTools
  // protocol, as a proxy's 502 and then as a catch-all page served 200. The
  // page said "Not logged in" of both.
  { const answers = [{ code: 502, type: 'text/html', body: '<html>bad gateway</html>' },
                     { code: 200, type: 'text/html', body: '<html>maintenance</html>' }];
    let answer = answers[0];
    let codesOnly = false;      // F430's leg: /api/me goes to the site, only the codes request is answered here
    const onPaused = (m, prm) => {
      if (m !== 'Fetch.requestPaused') { return; }
      const isCodes = /\/api\/recovery-codes/.test(prm.request?.url ?? '');
      if (codesOnly !== isCodes) { b.send('Fetch.continueRequest', { requestId: prm.requestId }).catch(() => {}); return; }
      b.send('Fetch.fulfillRequest', { requestId: prm.requestId, responseCode: answer.code,
                                       responseHeaders: [{ name: 'Content-Type', value: answer.type }],
                                       body: Buffer.from(answer.body).toString('base64') }).catch(() => {});
    };
    b.on(onPaused);
    await b.send('Fetch.enable', { patterns: [{ urlPattern: '*/api/me' }, { urlPattern: '*/api/recovery-codes' }] });
    for (answer of answers) {
      await b.navigate(`${origin}/account.html`);
      await b.waitFor("document.body.dataset.ready === '1'", 'account.html ready');
      const who = await b.eval("document.getElementById('who').textContent");
      check(!/Not logged in|Logged in as/.test(who) && who.includes(`did not answer as this page expects (HTTP ${answer.code})`),
            `account: an /api/me answered ${answer.code} by something that is not the site is not "Not logged in" ("${who}") (F410)`);
    }
    // V4-273 (F430): a 503 for new recovery codes is not "nothing happened":
    // the daemon may have issued them after the site stopped waiting, which
    // replaces the codes the user holds. The page used to say only that the
    // service was not answering.
    answer = { code: 503, type: 'application/json', body: '{"error":"unavailable"}' };
    codesOnly = true;
    { const rc = await act(b, 'account.html', { passphrase: PASS }, 'codes');
      check(rc.result !== 'ok' && /may no longer work/.test(rc.status),
            `account: a 503 for new recovery codes says the codes held may have been replaced ("${rc.status}") (F430)`); }
    await b.send('Fetch.disable');
    b.listeners.splice(b.listeners.indexOf(onPaused), 1);
    await b.navigate(`${origin}/account.html`);
    await b.waitFor("document.body.dataset.ready === '1'", 'account.html ready');
    const who = await b.eval("document.getElementById('who').textContent");
    check(/^Logged in as alice/.test(who), `account: and with the site answering again the same session is still logged in ("${who}") (the control)`); }

  // ---- phishing: a device whose pin is wrong ----
  await inPage(b, `
    const r = await store.get(${JSON.stringify(handle)});
    const decoy = client.newIdentity(${JSON.stringify(PASS)}, r.serverId);  // an MLDSAPK1 for "authd", wrong key
    await store.remove(r.handle);
    await store.create({ ...r, serverPub: decoy.publicImage });
    return true;`);
  // The page pins the server key the SITE sends; the phishing case is the
  // device's own stored pin disagreeing with the daemon, exercised directly:
  const ph = await inPage(b, `
    const r = await store.get(${JSON.stringify(handle)});
    try { await client.login({ ...params(r.handle), serverPub: r.serverPub, envelope: r.envelope }); return 'accepted'; }
    catch (e) { return e.stage + '/' + e.framesSent; }`);
  check(ph === 'server-hello/1', `phishing: a ServerHello not signed by the device's pinned key is refused after one frame (${ph})`);

  b2 = await Browser.launch(browserPath, extra);
  // On success recover.html NAVIGATES to enroll.html (the ticket is in the
  // site's session), so there is no result to wait for on the page itself.
  await b2.navigate(`${origin}/recover.html`);
  await b2.waitFor("document.body.dataset.ready === '1'", 'recover.html ready');
  const revokeDefault = await b2.eval("document.getElementById('revokeAll').checked");
  check(revokeDefault === false, 'recovery: revokeAll checkbox defaults unchecked (F453)');
  const canary2 = await writeCanary(b2);
  await b2.eval(`document.getElementById('user').value = 'alice';
                 document.getElementById('code').value = ${JSON.stringify(codes[0])};
                 document.getElementById('go').click();`);
  await b2.waitFor("location.pathname === '/enroll.html' && document.body.dataset.ready === '1'",
                   'the redirect to enroll after a recovery code is accepted');
  // F453: the original logged-in profile sees the recovery notice on /account.html
  // and can dismiss it via /api/recovery-ack.
  await b.navigate(`${origin}/account.html`);
  await b.waitFor("document.body.dataset.ready === '1'", 'account.html ready after recovery');
  const recNotice = await b.eval("({ text: document.getElementById('recovery-notice').textContent, hidden: document.getElementById('recovery-ack').hidden })");
  check(/recovery code was used/.test(recNotice.text) && recNotice.hidden === false,
        `recovery: other session sees recovery notice (${JSON.stringify(recNotice)}) (F453)`);
  await b.eval("(() => { delete document.body.dataset.result; document.getElementById('recovery-ack').click(); })()");
  await b.waitFor("!!document.body.dataset.result", 'recovery notice dismiss result', 6000);
  const ackedNotice = await b.eval("({ text: document.getElementById('recovery-notice').textContent, hidden: document.getElementById('recovery-ack').hidden })");
  check(ackedNotice.text === '' && ackedNotice.hidden === true,
        'recovery: Dismiss clears notice and hides button (F453)');
  // V4-188, F267: with a recovery in progress the enroll page ignored the
  // account name and the invitation and enrolled the key into the RECOVERING
  // account. Someone who sat down at that browser inside the session's
  // lifetime and "signed up" under their own name got a device on the other
  // person's account, and spent that person's recovery ticket.
  r = await act(b2, 'enroll.html', { user: 'mallory', invite: INVITE, passphrase: PASS });
  { const keys = await inPage(b2, 'return (await store.list()).length;');
    const still = await b2.eval("fetch('/api/session').then((x) => x.json()).then((j) => j.recovering)");
    check(r.result.startsWith('error') && /recovering alice/.test(r.status) && !/Enrolled/.test(r.status),
          `recovery: a different account name typed during a recovery is refused, and says whose recovery it is (${r.status}) (F267)`);
    check(keys === 0, `recovery: and no key was made for it (${keys} in the store) (F267)`);
    check(still === true, 'recovery: and the recovery is still there to finish (F267)');
    const left = await b2.eval("document.getElementById('invite').value.length + document.getElementById('passphrase').value.length");
    check(left === 0, `recovery: the invitation and the passphrase typed for it are not left in their fields (${left} characters) (F267)`); }
  r = await act(b2, 'enroll.html', { passphrase: PASS });      // no name: the recovery being finished
  check(r.result === 'ok' && /Enrolled alice/.test(r.status), `recovery: a fresh profile enrolls a new device with a code (${r.status})`);
  r = await act(b2, 'login.html', { passphrase: PASS });
  check(r.result === 'ok' && /Logged in as alice/.test(r.status), 'recovery: and the new device logs in');
  const handle2 = await inPage(b2, 'return (await store.list())[0].handle;');
  const held2 = [['the recovered device\'s key', await envOf(b2, handle2)]];

  // ---- at rest: both profiles, while the browsers still run (V4-27) ----
  // The canary first: unless the scan finds the bytes IndexedDB was given, a
  // clean result below would mean nothing. Chromium's two backends store them
  // differently. LevelDB (Edge on macOS) keeps the value whole. SQLite
  // (Chrome for Testing on Linux) puts a value longer than its in-page share
  // into overflow pages, each starting with a 4-byte pointer, so the 15
  // windows straddling a split are not contiguous on disk: 4,002 of 4,017 in
  // CI 39378680825, one split. A 4,032-byte value crosses at most two on
  // 4 KiB pages. A key in the clear would still show thousands of windows,
  // and one is a failure.
  for (const [br, canary, keys, h, name] of [[b, canary1, held, handle, 'profile 1'], [b2, canary2, held2, handle2, 'profile 2']]) {
    const c = scan(['--dir', br.profile, '--needle', hexFile(canary)]);
    check(c !== null && c.of === 4017 && c.found >= c.of - 30 && c.files > 0,
          `at rest, ${name}: a canary written into IndexedDB is found on disk, every window but at most two page splits' -- ` +
          `the scan sees what IndexedDB writes (${c ? `${c.found}/${c.of}; ${c.files} files, ${c.bytes} bytes` : 'scan failed'})`);
    for (const [what, env] of keys) {
      const k = scan(['--dir', br.profile, '--envelope', hexFile(env), '--pass', join(work, 'pass'), '--handle', h]);
      check(k !== null && k.of > 3800 && k.found === 0,
            `at rest, ${name}: no window of ${what} is anywhere in the profile (${k ? `${k.found} of ${k.of}` : 'scan failed'})`);
    }
    // And the key path's own proof that it can see: the last key, opened and
    // written into the profile in the clear by the helper, is found whole.
    const [lastWhat, lastEnv] = keys[keys.length - 1];
    const pl = scan(['--dir', br.profile, '--envelope', hexFile(lastEnv), '--pass', join(work, 'pass'), '--handle', h,
                     '--plant', join(br.profile, 'planted-key.bin')]);
    check(pl !== null && pl.found === pl.of && pl.of > 3800 && !existsSync(join(br.profile, 'planted-key.bin')),
          `at rest, ${name}: ${lastWhat}, planted in the profile in the clear, is found by the same scan, every window ` +
          `(${pl ? `${pl.found} of ${pl.of}` : 'scan failed'})`);
    const p8 = scan(['--dir', br.profile, '--needle', hexFile(Buffer.from(PASS, 'utf8').toString('hex'))]);
    const p16 = scan(['--dir', br.profile, '--needle', hexFile(Buffer.from(PASS, 'utf16le').toString('hex'))]);
    check(p8 !== null && p16 !== null && p8.found === 0 && p16.found === 0,
          `at rest, ${name}: the passphrase is in no file of the profile, as UTF-8 or UTF-16 ` +
          `(${p8 && p16 ? `${p8.found} of ${p8.of}, ${p16.found} of ${p16.of}` : 'scan failed'})`);
  }
  // V4-63 (audit F134): closing a browser that has died is bounded. A
  // Browser.close nobody answers, or a browser killed by a signal (exitCode
  // null, 'exit' already emitted), left close() waiting for ever, and this
  // test ran into CTest's 600 s limit with every check passed (CI 39820109257).
  {
    const b3 = await Browser.launch(browserPath, extra);
    const died = new Promise((r) => b3.proc.once('exit', r));
    b3.proc.kill('SIGKILL');
    await died;
    const t0 = Date.now();
    const closed = await Promise.race([b3.close().then(() => true), new Promise((r) => setTimeout(() => r(false), 20000))]);
    check(closed && Date.now() - t0 < 20000,
          `teardown: closing a browser that was killed returns, not waits for ever (${Date.now() - t0} ms)`);
  }
  // V4-207, F285: a launch that FAILS cleans up after itself. A browser that
  // started and never offered a DevTools port left its process running and
  // its profile directory behind: launch() threw, the caller had no Browser
  // to close, and nothing else knew the process existed.
  {
    const LAUNCH_CONTROL_WAITS = [1500, 5000, 15000];
    const scratch = mkdtempSync(join(tmpdir(), 'mldsa-fake-browser-'));
    const fake = join(scratch, 'fake-browser.sh'), pidFile = join(scratch, 'pid'), argFile = join(scratch, 'args');
    // The stand-in writes down its arguments, so the check below looks at
    // THE profile this launch made. It used to count every `mldsa-cdp-*` in
    // the temp directory before and after, and another browser test running
    // beside this one made one in between: "1 left" (V4-229, F318).
    writeFileSync(fake, `#!/bin/sh\nprintf '%s\\n' "$@" > '${argFile}'\necho $$ > '${pidFile}'\nexec sleep 120\n`, { mode: 0o755 });
    // V4-217, F294: the control is "a process existed", and 1.5 s was not
    // always enough for the stand-in to write its pid on a loaded machine
    // (once in about 75 runs of the whole suite: "refused, pid 0"). An
    // attempt that was given up on before the stand-in ran proves nothing
    // either way, so it is repeated with a longer wait; one that did run is
    // judged as before.
    let outcome = 'launched', pid = 0;
    for (const timeoutMs of LAUNCH_CONTROL_WAITS) {
      rmSync(pidFile, { force: true }); rmSync(argFile, { force: true });
      try { const fb = await Browser.launch(fake, [], { timeoutMs }); await fb.close(); outcome = 'launched'; }
      catch (e) { outcome = /DevTools port/.test(String(e.message)) ? 'refused' : `threw ${e.message}`; }
      pid = existsSync(pidFile) ? Number(readFileSync(pidFile, 'utf8')) : 0;
      if (pid > 0 || outcome !== 'refused') { break; }
    }
    let alive = pid > 0;
    for (let i = 0; i < 40 && alive; i++) {
      try { process.kill(pid, 0); await new Promise((r) => setTimeout(r, 50)); } catch { alive = false; }
    }
    check(outcome === 'refused' && pid > 0, `launch: a browser that never offers its DevTools port is given up on (${outcome}, pid ${pid}) (the control)`);
    check(!alive, 'launch: and its process is not left running (F285)');
    const profile = existsSync(argFile)
      ? (/^--user-data-dir=(.+)$/m.exec(readFileSync(argFile, 'utf8'))?.[1] ?? '') : '';
    check(profile.includes('mldsa-cdp-') && !existsSync(profile),
          `launch: nor its profile directory (${profile === '' ? 'the stand-in was given none' : existsSync(profile) ? 'left: ' + profile : 'removed'}) (F285)`);
    if (alive) { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
    rmSync(scratch, { recursive: true, force: true });
  }
} catch (e) {
  check(false, `unexpected: ${e.stack || e}`);
} finally {
  if (b) { await b.close(); }
  if (b2) { await b2.close(); }
  site.server.close();
  // Bounded too (F134), as wasm_interop's is: a fixture still there after
  // 3 s is killed.
  const exited = new Promise((r) => (fx.exitCode !== null || fx.signalCode !== null) ? r() : fx.once('exit', r));
  fx.kill();
  if (!(await Promise.race([exited.then(() => true), new Promise((r) => setTimeout(() => r(false), 3000))]))) {
    fx.kill('SIGKILL');
    await exited;
  }
  rmSync(work, { recursive: true, force: true });
}
console.log(fail ? '\nFAILED' : '\nAll checks passed');
process.exit(fail);
