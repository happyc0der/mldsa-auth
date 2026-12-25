/*
 * A reference SITE for the browser client (V4-13c) -- the site's code, not the
 * daemon's, like authd.mjs beside it. node:http only; no dependencies.
 *
 *   node server.mjs --authd-site /run/mldsa-authd/site.sock \
 *                   --authd-ws 127.0.0.1:8443   (or --authd-ws-unix /run/.../p.sock)
 *                   --server-id authd --server-pub server.pub \
 *                   --module-dir build-wasm/web --invite-file <0600 file> \
 *                   [--port 0] [--secure] [--trust-proxy]
 *
 * --secure is REQUIRED behind a TLS proxy: it marks the cookie Secure and makes
 * the Origin check expect https://, which is what a browser sends there --
 * without it every POST is refused as cross-origin. The invite is read from a
 * file because argv is readable by every process on the host (spec 12's rule
 * for passphrases, applied to the site's own secret); there is no --invite
 * flag (V4-279, F457). --trust-proxy takes the client's address from the RIGHTMOST
 * X-Forwarded-For entry, the one the proxy itself added (spec 14;
 * the recovery route's rate limit keys on it); without it the key is the TCP
 * peer, which behind a proxy is the proxy. Behind Caddy, /authd/v1 is routed to the daemon before it reaches
 * this process, so --authd-ws/--authd-ws-unix are used only without a proxy.
 *
 * (opt.host and opt.onTiming exist for tools/phone_timing.mjs only; without
 * opt.onTiming the timing page itself is not served either, F455.)
 *
 * Any other flag, a flag given twice, or one with no value stops the site at
 * start, as do a missing --authd-site, --server-id, --server-pub,
 * --module-dir or --invite-file (V4-279, F457).
 *
 * What it demonstrates, because a site gets each of these wrong at its peril:
 *
 *   * THE LOGIN CODE ARRIVES IN A REQUEST BODY (spec 14, erratum 34). The page
 *     POSTs it to /api/login on this origin; the code never appears in a URL,
 *     so never in a proxy log, a Referer or browser history. This server
 *     EXCHANGEs it over the local socket with the state it put in the session,
 *     and keeps the token SERVER-SIDE: page JavaScript never sees it.
 *   * THE STATE IS PER LOGIN. /api/session issues a fresh random `state` for the
 *     page to put in the WebSocket URL; the daemon binds it into the login code
 *     and EXCHANGE must present it (Req 5), so a code cannot be replayed into
 *     somebody else's session (login-CSRF).
 *   * EVERY POST MUST COME FROM THIS ORIGIN (the Origin header), on top of a
 *     SameSite=Strict, HttpOnly session cookie -- `__Host-sid` behind TLS.
 *   * NO API REQUEST THAT ANOTHER SITE STARTED (Sec-Fetch-Site): a link there
 *     arrives without the Strict cookie, and answering it with a new one
 *     logged the visitor out (V4-133, audit F216).
 *   * A NEW SESSION ID AT EVERY CHANGE OF PRIVILEGE (a login, a signup, a
 *     recovery), and a BOUNDED session table (V4-58, audit F131 and F132; see
 *     the table's own comment below).
 *   * A STRICT CSP on every response. `'wasm-unsafe-eval'` is required for any
 *     page that compiles WebAssembly and allows nothing else; there is no
 *     inline script anywhere, and no eval.
 *   * The /authd/v1 WebSocket is proxied to the daemon here, the job Caddy does
 *     in production (deploy/Caddyfile.example), so the page is same-origin with
 *     its WebSocket in tests exactly as it is when deployed.
 *   * THE DAEMON BEING AWAY IS NOT THE DAEMON REFUSING (V4-127, audit F210). A
 *     session ends when the daemon says its token is dead, and not when the
 *     daemon cannot be asked: it restarts on an upgrade, a configuration
 *     change or a watchdog kill, and the tokens it issued are still good when
 *     it is back. Until then the answer is 503 `unavailable`.
 *   * Enrollment is gated by the site's own account check -- here an invite
 *     secret, in a real site whatever it already uses -- because the site, not
 *     the daemon, decides who may have an account (spec 10.1).
 */
import http from 'node:http';
import net from 'node:net';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { Authd, AuthdError, exchange, enroll, verify, logout, recoveryIssue, recoveryUse } from './authd.mjs';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const REPO = resolve(HERE, '..', '..');

// The request headers the WebSocket relay forwards to the daemon (F271): the
// ones RFC 6455's opening handshake is made of, and Origin, which the daemon
// may log. Not cookies, not anything else the browser adds.
const WS_FORWARD = new Set(['host', 'upgrade', 'connection', 'sec-websocket-key', 'sec-websocket-version', 'origin']);

export const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "connect-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const MIME = { '.html': 'text/html; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
               '.js': 'text/javascript; charset=utf-8', '.wasm': 'application/wasm',
               '.css': 'text/css; charset=utf-8' };

// The command line, strictly (V4-279, F457). Unknown words used to be
// skipped and unknown flags kept: a misspelled --authd-site started a site
// that answered 503 to every login for good, `--secure=1 --trust-proxy`
// dropped both, and `--invite <path>` made the path the invite.
const FLAGS = new Set(['secure', 'trust-proxy']);
const VALUED = new Set(['authd-site', 'authd-ws', 'authd-ws-unix', 'server-id', 'server-pub',
                        'module-dir', 'invite-file', 'port']);
const REQUIRED = ['authd-site', 'server-id', 'server-pub', 'module-dir', 'invite-file'];
export function args(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i].startsWith('--') ? argv[i].slice(2) : null;
    if (k === null || (!FLAGS.has(k) && !VALUED.has(k))) {
      throw new Error(`server.mjs: unknown argument ${JSON.stringify(argv[i])}`);
    }
    if (Object.hasOwn(a, k)) { throw new Error(`server.mjs: --${k} given twice`); }
    if (FLAGS.has(k)) { a[k] = true; continue; }
    const v = argv[i + 1];
    if (v === undefined || v === '' || v.startsWith('--')) { throw new Error(`server.mjs: --${k} needs a value`); }
    a[k] = v;
    i++;
  }
  for (const k of REQUIRED) {
    if (!Object.hasOwn(a, k)) { throw new Error(`server.mjs: --${k} is required`); }
  }
  if (Object.hasOwn(a, 'port') && !/^[0-9]{1,5}$/.test(a.port)) {
    throw new Error(`server.mjs: --port must be a number, not ${JSON.stringify(a.port)}`);
  }
  return a;
}

// "host:port" or "[v6]:port" -> { host, port }, or it throws (F234). The port
// is the text after the LAST colon and must be 1..65535 in plain digits.
export function hostPort(s) {
  const m = typeof s === 'string' ? /^(?:\[([^\]]+)\]|([^:\[\]]+)):([0-9]{1,5})$/.exec(s) : null;
  const port = m ? Number(m[3]) : 0;
  if (!m || port < 1 || port > 65535) {
    throw new Error(`startSite: authdWs must be host:port (or [v6]:port), not ${JSON.stringify(s)}`);
  }
  return { host: m[1] ?? m[2], port };
}

// The rate limiter's key for a client address (V4-78, F155): an IPv4 address
// as itself (an IPv4-mapped IPv6 one too), an IPv6 address as its /64, which
// is what one subscriber is commonly given -- keyed by the full address, one
// /64 is an endless supply of fresh buckets. Anything else is one key.
export function limiterKey(addr) {
  const a = String(addr).replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(a);
  if (mapped) { return mapped[1]; }
  if (net.isIPv4(a)) { return a; }
  if (!net.isIPv6(a)) { return '?'; }
  let [head, tail] = a.split('::');
  const h = head ? head.split(':') : [], t = tail !== undefined && tail !== '' ? tail.split(':') : [];
  if (t.length && net.isIPv4(t[t.length - 1])) { t.splice(-1, 1, '0', '0'); }   // an embedded IPv4 tail
  const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return groups.slice(0, 4).map((g) => parseInt(g || '0', 16).toString(16)).join(':') + '::/64';
}

// Whether a request's Host may be served (V4-88, F177). The Origin checks
// compare Origin with Host, and a DNS-rebinding page has both set to its own
// name, so on its own that check passes it. A rebound page's Host is always
// a DNS name it controls: never an IP literal, never `localhost` (which a
// browser resolves itself). Behind the proxy (--trust-proxy) the proxy has
// already matched the site's name, so any Host it forwards is served.
export function hostAllowed(hostHeader, opt = {}) {
  if (opt.trustProxy) { return true; }
  const raw = String(hostHeader ?? '');
  if (raw === '') { return false; }
  let name;
  try { name = new URL(`http://${raw}`).hostname.toLowerCase(); } catch { return false; }
  name = name.replace(/^\[|\]$/g, '');
  if (net.isIP(name) !== 0) { return true; }
  if (name === 'localhost' || name.endsWith('.localhost')) { return true; }
  const own = String(opt.host ?? '').toLowerCase().replace(/^\[|\]$/g, '');
  if (own !== '' && name === own) { return true; }
  return (opt.hostNames ?? []).some((h) => String(h).toLowerCase() === name);
}

// Elapsed time, not the time of day (V4-272, F434). The recovery limiter and
// the session table measure intervals; on the wall clock a step back made a
// bucket's refill negative, and every client that had one was answered 429 on
// /api/recover for about the size of the step, and a step forward ended every
// session at once. A ticket's expiry is the DAEMON'S wall-clock time and is
// still compared with Date.now().
const monoMs = () => Math.floor(performance.now());

export async function startSite(opt) {
  const sessions = new Map();       // sid -> { sid, seen, state, user, token, signupUser, ticket }, least recently used first
  // F453: recent recovery notices per user (bounded FIFO by recovery time, monotonic TTL).
  const RECOVERY_NOTICE_TTL_MS = Number.isInteger(opt.recoveryNoticeTtlMs) && opt.recoveryNoticeTtlMs > 0
    ? opt.recoveryNoticeTtlMs : 24 * 3600 * 1000;
  const RECOVERY_NOTICE_MAX = Number.isInteger(opt.recoveryNoticeMax) && opt.recoveryNoticeMax > 0
    ? opt.recoveryNoticeMax : 10000;
  const recentRecoveries = new Map();   // user -> { monoAt, at, revokedAll }, oldest recovery first
  const pruneRecentRecoveries = (now) => {
    for (const [u, entry] of recentRecoveries) {
      if (now - entry.monoAt < RECOVERY_NOTICE_TTL_MS && recentRecoveries.size <= RECOVERY_NOTICE_MAX) { break; }
      recentRecoveries.delete(u);
    }
  };
  const recordRecovery = (user, revokedAll) => {
    const now = monoMs();
    recentRecoveries.delete(user);
    recentRecoveries.set(user, { monoAt: now, at: new Date().toISOString(), revokedAll: !!revokedAll });
    pruneRecentRecoveries(now);
  };
  const getRecentRecovery = (user) => {
    const now = monoMs();
    pruneRecentRecoveries(now);
    const entry = recentRecoveries.get(user);
    if (!entry) { return null; }
    if (now - entry.monoAt >= RECOVERY_NOTICE_TTL_MS) {
      recentRecoveries.delete(user);
      return null;
    }
    return { at: entry.at, revokedAll: entry.revokedAll };
  };
  const csp = opt.csp ?? CSP;
  const serverPubHex = Buffer.from(opt.serverPub).toString('hex');
  // Static roots: the pages, the transport, the wasm module. Nothing else is served.
  const ROOTS = {
    '/': join(REPO, 'web', 'pages'),
    '/client/': join(REPO, 'web', 'client'),
    '/module/': resolve(opt.moduleDir),
  };
  const TIMING_FILES = new Set(['timing.html', 'timing.mjs'].map((f) => join(ROOTS['/'], f).toLowerCase()));

  // /api/recover answers anyone, so it is limited per client (V4-76, F143): a
  // bucket of RECOVER_BURST attempts that refills one per RECOVER_REFILL_MS,
  // in a table bounded like the session table. It is not what stops guessing
  // -- 80-bit codes and the daemon's lockout do -- but it bounds how fast one
  // client can spend the daemon's Argon2id time or a user's five attempts.
  // A full table evicts the least recently used bucket, spent or not (F587):
  // a client with ten thousand addresses gets its attempts back sooner. The
  // other choice, keeping spent buckets, lets those addresses fill the table
  // and deny recovery to everyone else, which is worse.
  const RECOVER_BURST = opt.recoverBurst ?? 5;
  const RECOVER_REFILL_MS = opt.recoverRefillMs ?? 60 * 1000;
  const RECOVER_KEYS_MAX = 10000;
  const recoverBuckets = new Map();
  // F697 (V4-345): guesses at the invitation have a table of their own,
  // with the same rule, so that a wrong invitation does not spend an
  // attempt at recovery or the other way about.
  // One client is whatever clientKey() says it is. Behind a proxy and
  // without trustProxy that is the proxy, for every visitor: ten wrong
  // invitations from anyone would then refuse everyone's, right ones too.
  const SIGNUP_BURST = opt.signupBurst ?? 10;
  const signupBuckets = new Map();
  const clientKey = (req) => {
    let addr = req.socket.remoteAddress || '';
    if (opt.trustProxy) {
      // The RIGHTMOST entry (V4-79, F159): the address the proxy itself saw.
      // Everything to its left is whatever the client sent, so the leftmost
      // entry let a client choose its own bucket. Rightmost is the proxy's
      // whether it replaces the header (Caddy's default for an untrusted
      // client) or appends to it.
      const parts = String(req.headers['x-forwarded-for'] || '').split(',').map((x) => x.trim()).filter(Boolean);
      if (parts.length) { addr = parts[parts.length - 1]; }
    }
    return limiterKey(addr);
  };
  // `spend` false only asks whether the client has an attempt left (F697).
  const takeToken = (buckets, burst, req, spend) => {
    const key = clientKey(req), now = monoMs();
    let b = buckets.get(key);
    if (b) {
      buckets.delete(key);              // re-inserted below: the Map's order is least recently used first
      b.tokens = Math.min(burst, b.tokens + Math.floor((now - b.at) / RECOVER_REFILL_MS));
      if (b.tokens < burst) { b.at += Math.floor((now - b.at) / RECOVER_REFILL_MS) * RECOVER_REFILL_MS; } else { b.at = now; }
    } else {
      b = { tokens: burst, at: now };
    }
    buckets.set(key, b);
    if (buckets.size > RECOVER_KEYS_MAX) { buckets.delete(buckets.keys().next().value); }
    if (b.tokens <= 0) { return false; }
    if (spend) { b.tokens--; }
    return true;
  };
  const takeRecoverToken = (req) => takeToken(recoverBuckets, RECOVER_BURST, req, true);
  const takeSignupToken = (req, spend) => takeToken(signupBuckets, SIGNUP_BURST, req, spend);

  // A site started with no invite refuses to start (V4-129, F212): the old
  // comparison was `invite !== opt.invite`, and with neither side set that is
  // undefined against undefined -- a signup that offered nothing was vouched.
  if (typeof opt.invite !== 'string' || opt.invite === '') {
    throw new Error('startSite: an invite is required');
  }
  // Without the daemon's site socket every route answered 503 for good, which
  // looked like the daemon being away, not like the site's own setting (F457).
  if (typeof opt.authdSite !== 'string' || opt.authdSite === '') {
    throw new Error('startSite: authdSite (the daemon\'s site socket) is required');
  }
  const INVITE_DIGEST = createHash('sha256').update(opt.invite).digest();
  // The daemon's WebSocket address is parsed HERE, at start (V4-158, F234).
  // It was split at the first upgrade instead: with no port, net.connect(NaN)
  // threw inside the 'upgrade' listener, outside every catch, and the site --
  // which had started normally -- ended at the first visitor's WebSocket.
  const AUTHD_WS = opt.authdWs === undefined || opt.authdWs === null ? null : hostPort(opt.authdWs);

  // One request to the daemon, given up on after AUTHD_TIMEOUT_MS (V4-127,
  // F210): a daemon that accepts and never answers held the browser's request
  // open for as long as it stayed that way.
  const AUTHD_TIMEOUT_MS = opt.authdTimeoutMs ?? 10 * 1000;
  // F696 (V4-345): a request that SPENDS something at the daemon -- a
  // recovery code, a login code -- is waited for three times as long. The
  // daemon acts on a request it has read whether or not the site is still
  // listening: answered a moment after the deadline, RECOVERY-USE had used
  // one of the user's five codes and the visitor was told "unavailable".
  // A longer wait does not close that, it makes it need a daemon thirty
  // seconds behind; closing it is the daemon's (a request that carries its
  // own deadline), and is recorded.
  const AUTHD_SPEND_TIMEOUT_MS = opt.authdSpendTimeoutMs ?? 3 * AUTHD_TIMEOUT_MS;
  const withAuthd = async (fn, ms = AUTHD_TIMEOUT_MS) => {
    const a = new Authd(opt.authdSite);
    let timer, late = false;
    const limit = new Promise((_, reject) => {
      timer = setTimeout(() => { late = true; reject(new Error('authd: no answer')); }, ms);
    });
    try {
      await Promise.race([a.connect(), limit]);
      return await Promise.race([fn(a), limit]);
    } finally {
      clearTimeout(timer);
      if (late) { a.destroy(); } else { a.close(); }
    }
  };
  // What a failed request to the daemon was (F210). The daemon REFUSED when
  // it answered with one of its own codes; every other failure -- no socket,
  // a connection closed under the request, no answer in time, `internal`,
  // `busy`, an answer that is not one -- is the daemon being AWAY, which says
  // nothing about the token, the code or the account that was asked about.
  const AWAY = new Set(['connection-closed', 'malformed-response', 'internal', 'busy']);
  const away = (e) => !(e instanceof AuthdError) || AWAY.has(e.code);
  const unavailable = (res) => send(res, 503, { error: 'unavailable' });

  // The session table (V4-58, audit F131 and F132). What a site's sessions need,
  // which this one lacked:
  //   * A NEW ID AT EVERY CHANGE OF PRIVILEGE -- a login, a signup, a recovery
  //     -- with the old id dropped (session fixation, F131).
  //   * `__Host-sid` behind TLS: the prefix makes a browser accept the cookie
  //     only if it is Secure, host-only and Path=/. (Plain `sid` without
  //     --secure: the prefix needs Secure, and tests run over http.)
  //   * A BOUNDED TABLE (F132). An idle session expires, a logout removes its
  //     own, and sessions nobody has logged into are capped, the least
  //     recently used evicted first; logged-in sessions are never evicted. A
  //     visitor whose pre-login session is evicted under load simply starts
  //     the login again; one in the middle of a recovery or a signup cannot,
  //     so those are evicted last (F215). A deployment also rate-limits per
  //     client in front of the site.
  const COOKIE = opt.secure ? '__Host-sid' : 'sid';
  const COOKIE_RE = new RegExp(`(?:^|;\\s*)${COOKIE}=([0-9a-f]{64})(?=;|$)`, 'g');
  const IDLE_MS = opt.sessionIdleMs ?? 30 * 60 * 1000;
  const MAX_ANON = opt.maxAnonSessions ?? 10000;
  let anon = 0;                     // sessions with no token: the ones the cap bounds
  // Ids rotated away in the last REPLACED_MS, oldest first, at most
  // MAX_REPLACED of them (F456). Longer than a request to the daemon may take.
  const replaced = new Map();
  const REPLACED_MS = opt.replacedMs ?? 60 * 1000;
  const MAX_REPLACED = opt.maxReplaced ?? 10000;

  const drop = (s) => {
    if (sessions.delete(s.sid) && !s.token) { anon--; }
  };
  const create = (res) => {
    const now = monoMs();
    // The table is in least-recently-used order, so the expired ones are at the
    // front: dropping them costs nothing per request that is not reclaimed.
    for (const old of sessions.values()) {
      if (now - old.seen <= IDLE_MS) { break; }
      drop(old);
    }
    // Three passes (V4-132, F215). A session that holds a recovery ticket or a
    // vouched signup is not logged in, but evicting it costs its visitor
    // something a new login does not give back: the ticket's single-use
    // recovery code is already spent. Cookieless requests cost nothing to
    // send, so the sessions holding nothing go first. Vouched signups go
    // next: the invite is shared and makes as many as its holder likes.
    // Tickets go last: each one cost a valid recovery code.
    // A ticket counts only while the daemon would still take it (F458): the
    // F304 expiry check runs when a session is touched, so an untouched one
    // kept the top rank for up to its last twenty idle minutes.
    const live = (t) => t !== null && !(Number.isFinite(t.expires) && t.expires * 1000 <= Date.now());
    const rank = (o) => (live(o.ticket) ? 2 : o.signupUser !== null ? 1 : 0);
    for (const tier of [0, 1, 2]) {
      if (anon < MAX_ANON) { break; }
      for (const old of sessions.values()) {
        if (anon < MAX_ANON) { break; }
        if (!old.token && rank(old) === tier) { drop(old); }
      }
    }
    const sid = randomBytes(32).toString('hex');
    const s = { sid, seen: now, state: null, user: null, token: null, signupUser: null, ticket: null };
    sessions.set(sid, s);
    anon++;
    res.setHeader('Set-Cookie', `${COOKIE}=${sid}; HttpOnly; SameSite=Strict; Path=/${opt.secure ? '; Secure' : ''}`);
    return s;
  };
  const session = (req, res) => {
    // Every cookie of the name is looked at, and the first that names a live
    // session is the visitor's (F367). Only the first was: without --secure
    // a sibling host can plant a second `sid`, and one that named nothing --
    // sent ahead of the real one -- made every request a new visitor. Under
    // --secure the __Host- prefix lets nobody else set the cookie at all.
    let s;
    for (const m of (req.headers.cookie || '').matchAll(COOKIE_RE)) {
      const named = sessions.get(m[1]);
      if (named && (s === undefined || monoMs() - named.seen <= IDLE_MS)) { s = named; }
      if (s && monoMs() - s.seen <= IDLE_MS) { break; }
    }
    if (s && monoMs() - s.seen <= IDLE_MS) {
      // F304: a ticket past the daemon's own expiry is no longer held. It
      // stayed, so the session kept saying it was recovering, kept refusing
      // any other account name on the enroll page, and kept the eviction
      // rank a live ticket earns, for as long as it was touched.
      if (s.ticket && Number.isFinite(s.ticket.expires) && s.ticket.expires * 1000 <= Date.now()) { s.ticket = null; }
      sessions.delete(s.sid);         // to the back: most recently used
      sessions.set(s.sid, s);
      s.seen = monoMs();
      return s;
    }
    if (s) { drop(s); }
    // A cookie that names a session rotated away moments ago is a request
    // that left before the rotation's answer arrived (V4-279, F456). A new
    // session for it would set a new cookie, and that answer, landing after
    // the rotation's, would replace the cookie the visitor now logs in with.
    // It gets no session and no cookie: null, refused by the caller.
    for (const m of (req.headers.cookie || '').matchAll(COOKIE_RE)) {
      const at = replaced.get(m[1]);
      if (at !== undefined && monoMs() - at <= REPLACED_MS) { return null; }
    }
    return create(res);
  };
  // A new id for what the session is about to become; the old id is dropped
  // with everything it held (F131), and remembered for REPLACED_MS as
  // replaced -- only so that a request still carrying it sets no cookie.
  // A replaced id names no session: it cannot be used to reach the new one.
  const rotate = (res, s) => {
    drop(s);
    replaced.delete(s.sid);
    replaced.set(s.sid, monoMs());
    for (const [old, at] of replaced) {
      if (replaced.size <= MAX_REPLACED && monoMs() - at <= REPLACED_MS) { break; }
      replaced.delete(old);
    }
    return create(res);
  };
  // Before a logged-in session is rotated away, its token is ended at the
  // daemon (F366). rotate() drops the session and everything it held, the
  // token included -- which only forgot it: a second login, a signup or a
  // recovery on a logged-in session left the old token valid at the daemon
  // until it expired, where /api/logout would have ended it.
  // F743 (V4-353): ONE request at a time may replace a session. A signup
  // and a recovery sent together on one cookie both answered 200 and left
  // two live sessions where there had been one; the browser kept whichever
  // Set-Cookie arrived last, and the other request's work -- a recovery
  // code spent, a ticket held -- was on a session nobody had the id of.
  // Claimed before anything is spent at the daemon; node runs one handler
  // at a time between awaits, so the check and the claim are one step.
  const claim = (res, s) => {
    if (s.replacing || sessions.get(s.sid) !== s) {
      send(res, 409, { error: 'session-busy' });
      return false;
    }
    s.replacing = true;
    return true;
  };
  const retire = async (s) => {
    const token = s.token;
    if (token) { try { await withAuthd((a) => logout(a, token)); } catch { /* already gone, or the daemon is away */ } }
  };
  const authenticate = (s, user, token) => {
    if (!s.token) { anon--; }
    s.user = user;
    s.token = token;
  };
  // Forgets the session, and tells the browser to forget its cookie.
  const end = (res, s) => {
    drop(s);
    res.setHeader('Set-Cookie', `${COOKIE}=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/${opt.secure ? '; Secure' : ''}`);
  };

  const send = (res, code, body, type = 'application/json; charset=utf-8') => {
    res.writeHead(code, {
      'Content-Type': type, 'Content-Security-Policy': csp, 'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
    });
    res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
  };

  // A request's JSON object, or a refusal carrying the status to answer it
  // with (V4-66, audit F136): a body that is not a JSON object is 400, and one
  // over 16 KiB is 413 once it has been read to its end (an answer sent before
  // then can be lost to a reset); past 1 MiB the connection is dropped.
  // The bytes are decoded ONCE, at the end (V4-175, F248). Each chunk used to
  // be decoded by itself, so a character whose bytes arrived in two chunks
  // became two U+FFFD: a correct invite or recovery field holding a non-ASCII
  // character was refused whenever the network split it there. Bytes that
  // are not UTF-8 at all are 400, not replaced.
  const body = (req) => new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    const refuse = (status, why) => reject(Object.assign(new Error(why), { status }));
    req.on('data', (d) => {
      n += d.length;
      if (n > 1048576) { req.destroy(); refuse(0, 'dropped'); return; }
      if (n <= 16384) { chunks.push(d); }
    });
    req.on('end', () => {
      if (n > 16384) { return refuse(413, 'too large'); }
      let b, v;
      try { b = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)); } catch { return refuse(400, 'not UTF-8'); }
      try { v = b ? JSON.parse(b) : {}; } catch { return refuse(400, 'malformed JSON'); }
      if (v === null || typeof v !== 'object' || Array.isArray(v)) { return refuse(400, 'not a JSON object'); }
      resolve(v);
    });
  });

  const api = {
    // Only for tools/phone_timing.mjs (V4-13d), and only when it asked: a
    // site without opt.onTiming has no such route. The page's numbers are
    // checked for shape and nothing else -- they are a measurement report
    // from a device the operator is holding, not an input to anything.
    ...(opt.onTiming ? { 'POST /api/timing': async (req, res) => {
      const t = await body(req);
      const num = (x) => typeof x === 'number' && Number.isFinite(x) && x >= 0 && x < 600000;
      // V4-26: `secure` (was the page a secure context?) and `jsLoopMs` (the
      // page's no-crypto JIT probe) are what make a row readable (F119), so a
      // row without them, or with them mistyped, is refused rather than kept.
      if (!num(t.sealMs) || !Array.isArray(t.loginMs) || t.loginMs.length < 1 || t.loginMs.length > 10 ||
          !t.loginMs.every(num) || typeof t.ua !== 'string' || t.ua.length > 512 ||
          typeof t.secure !== 'boolean' || !num(t.jsLoopMs)) {
        return send(res, 400, { error: 'malformed timing' });
      }
      opt.onTiming({ ua: t.ua, cores: Number.isInteger(t.cores) ? t.cores : null,
                     memoryGiB: num(t.memoryGiB) ? t.memoryGiB : null, sealMs: t.sealMs, loginMs: t.loginMs,
                     secure: t.secure, jsLoopMs: t.jsLoopMs });
      send(res, 200, { ok: true });
    } } : {}),
    // The page's starting point: a FRESH state for its next login, and the
    // server identity to pin (a real site would ship the pin in the page itself).
    'GET /api/session': async (req, res, s) => {
      s.state = randomBytes(16).toString('hex');
      send(res, 200, { state: s.state, serverId: opt.serverId, serverPub: serverPubHex,
                       user: s.user, signupUser: s.signupUser, recovering: !!s.ticket,
                       // Whose recovery this session holds (V4-188, F267): the
                       // enroll page says so, and refuses another name. It is
                       // the name this session's own visitor typed.
                       recoveringUser: s.ticket ? s.ticket.user : undefined });
    },
    'POST /api/login': async (req, res, s) => {
      const { code } = await body(req);
      if (!s.state || typeof code !== 'string') { return send(res, 400, { error: 'no login in progress' }); }
      if (!claim(res, s)) { return; }                      // F743, before the state and the code are spent
      const state = s.state;
      s.state = null;               // one state, one login
      try {
        const r = await withAuthd((a) => exchange(a, code, state), AUTHD_SPEND_TIMEOUT_MS);
        await retire(s);
        authenticate(rotate(res, s), r.user, r.token);     // F131: a new id for the logged-in session
        send(res, 200, { user: r.user, handle: r.handle, role: r.role });
      } catch (e) {
        s.replacing = false;
        if (away(e)) { return unavailable(res); }          // F210: not a refusal
        // ONE refusal for every reason (V4-96, F166): the daemon's code (a
        // used, expired or revoked code, a disabled user) is not the
        // browser's business, and naming it told a code's holder about the
        // account behind it.
        send(res, 403, { error: 'login-failed' });
      }
    },
    'GET /api/me': async (req, res, s) => {
      if (!s.token) { return send(res, 401, { error: 'not logged in' }); }
      try {
        const r = await withAuthd((a) => verify(a, s.token));
        send(res, 200, { user: r.user, handle: r.handle, recentRecovery: getRecentRecovery(r.user) });
      }
      catch (e) {
        // F210: only the daemon's own refusal ends the session. This used to
        // end it on ANY failure, so a daemon restart logged out every visitor
        // whose page asked in that moment, and answered with Node's error
        // name (`ENOENT`) as the reason.
        if (away(e)) { return unavailable(res); }
        // Only a session still in the table has a cookie of its own to clear
        // (V4-279, F456). A login, signup or recovery in another tab ends the
        // old token at the daemon and rotates the session away (F366); this
        // request's VERIFY, refused for that, would otherwise clear the
        // cookie by name -- the NEW session's, set by the other tab.
        // F764 (V4-358): nor one that another request has claimed and is
        // about to replace: that request ended the token this VERIFY was
        // refused for, and the cookie it is about to set is not this one's
        // to clear.
        if (sessions.get(s.sid) === s && !s.replacing) { end(res, s); }
        send(res, 401, { error: e.code });
      }
    },
    'POST /api/logout': async (req, res, s) => {
      // F756 (V4-357): a logout is one of the requests that end a session,
      // and takes the same claim (F743). It did not: while it waited for the
      // daemon, a login on the same cookie replaced the session, and the
      // logout then cleared the cookie by name -- the NEW session's -- and
      // ended the old token a second time. The visitor was left logged out
      // in the browser and logged in at the site, on an id nobody held,
      // with a token nothing would end before it expired.
      if (!claim(res, s)) { return; }
      await retire(s);
      end(res, s);
      send(res, 200, { ok: true });
    },
    // The site's own account check. Here: an invite secret. A real site uses
    // whatever it already trusts (a verified e-mail, an admin approval...).
    // The secret is compared as two SHA-256 digests in constant time (V4-129,
    // audit F212): a string comparison stops at the first character that
    // differs, and how long a refusal took would say how much of a guess was
    // right. Hashing first also makes the two inputs the same length.
    'POST /api/signup': async (req, res, s) => {
      const { user, invite: offered } = await body(req);
      // F697 (V4-345): guesses at the invitation are counted, as
      // /api/recover's are. Three hundred wrong ones from one address were
      // each answered 403. A client with no attempt left is refused before
      // the invitation is looked at, right or wrong; only a wrong one
      // spends an attempt, so signing up is not limited.
      if (!takeSignupToken(req, false)) { return send(res, 429, { error: 'rate-limited' }); }
      const vouched = typeof offered === 'string' &&
        timingSafeEqual(createHash('sha256').update(offered).digest(), INVITE_DIGEST);
      if (!vouched) { takeSignupToken(req, true); }
      if (typeof user !== 'string' || !/^[a-z0-9._-]{1,32}$/.test(user) || !vouched) {
        return send(res, 403, { error: 'signup refused' });
      }
      // F737: a signup does not throw away a recovery that is under way.
      // The session's ticket was dropped with the session, and the recovery
      // code that had bought it was spent for nothing.
      if (s.ticket) { return send(res, 409, { error: 'recovery-in-progress' }); }
      if (!claim(res, s)) { return; }
      await retire(s);
      rotate(res, s).signupUser = user;                    // F131: the account a planted id must not be able to claim
      send(res, 200, { user });
    },
    // The page generated the key; the site enrolls its PUBLIC half for the
    // account it has vouched for -- or, during recovery, with the ticket it
    // holds server-side.
    'POST /api/enroll': async (req, res, s) => {
      const { handle, pub, user: meant } = await body(req);
      const user = s.ticket ? s.ticket.user : s.signupUser;
      if (!user || typeof handle !== 'string' || typeof pub !== 'string') { return send(res, 403, { error: 'nothing to enroll' }); }
      // F737 (V4-352): the page says which account it means, and this is
      // refused if the session now names another. The account was decided
      // here, when the request arrived: two tabs of one browser share the
      // session, and a recovery begun in one between the other's signup and
      // its enrollment put the second tab's new key on the recovered
      // account. A page that says nothing is served as before.
      if (meant !== undefined && meant !== user) { return send(res, 409, { error: 'another-account' }); }
      const img = Buffer.from(pub, 'hex');
      const pk = img.subarray(9 + img[8]);            // MLDSAPK1: magic(8) id_len(1) id pk
      try {
        await withAuthd((a) => enroll(a, { user, handle, pk, ticket: s.ticket ? s.ticket.ticket : undefined,
                                           signup: !s.ticket }));   // F145: a signup is a NEW account
        s.signupUser = null; s.ticket = null;
        send(res, 200, { user, handle });
      } catch (e) {
        if (away(e)) { return unavailable(res); }
        // F304: the daemon says the ticket is spent or expired; it will say
        // so every time, so the session stops holding it.
        if (e.code === 'ticket-invalid') { s.ticket = null; }
        // F418: one word for both conflicts. Passed through as the daemon
        // gave them, `pk-in-use` and `exists-different-key` told anyone
        // holding an invitation or a ticket, as often as they liked and
        // with no proof of possession, whether a public key or a handle was
        // enrolled -- the answer ROTATE hides on purpose (spec 6.3).
        const conflict = e.code === 'pk-in-use' || e.code === 'exists-different-key';
        send(res, 403, { error: conflict ? 'enroll-refused' : e.code });
      }
    },
    // Minting recovery codes needs a LOGIN, not only a session (V4-62, the
    // owner's decision). The page logs in again -- the device key and the
    // passphrase -- under a state from /api/session, and sends that login's
    // code; the codes are minted only if the code is the session's own
    // user's. A session cookie on its own cannot mint them.
    'POST /api/recovery-codes': async (req, res, s) => {
      if (!s.token) { return send(res, 401, { error: 'not logged in' }); }
      const { code } = await body(req);
      if (!s.state || typeof code !== 'string') { return send(res, 401, { error: 'login required' }); }
      const state = s.state;
      s.state = null;               // one state, one login
      let again;
      try { again = await withAuthd((a) => exchange(a, code, state), AUTHD_SPEND_TIMEOUT_MS); }
      catch (e) { return away(e) ? unavailable(res) : send(res, 403, { error: 'login-failed' }); }   // F166, F210, as /api/login
      // The session keeps the token it had; this login's token is not kept.
      try { await withAuthd((a) => logout(a, again.token)); } catch { /* already gone */ }
      if (again.user !== s.user) { return send(res, 403, { error: 'login is another user' }); }
      try { send(res, 200, { codes: await withAuthd((a) => recoveryIssue(a, s.user, 5)) }); }
      catch (e) { if (away(e)) { return unavailable(res); } send(res, 403, { error: e.code }); }
    },
    'POST /api/recovery-ack': async (req, res, s) => {
      if (!s.token || !s.user) { return send(res, 401, { error: 'not logged in' }); }
      recentRecoveries.delete(s.user);
      send(res, 200, { ok: true });
    },
    'POST /api/recover': async (req, res, s) => {
      const { user, code, revokeAll } = await body(req);
      // F743: a second recovery does not throw away the first's ticket, any
      // more than a signup does (F737) -- and is refused BEFORE its code is
      // spent or an attempt counted: nothing was guessed. Nor do two
      // requests replace one session between them.
      if (s.ticket) { return send(res, 409, { error: 'recovery-in-progress' }); }
      if (revokeAll !== undefined && typeof revokeAll !== 'boolean') {
        return send(res, 400, { error: 'bad-request' });
      }
      if (!takeRecoverToken(req)) { return send(res, 429, { error: 'rate-limited' }); }
      // Strings only (V4-89, F178); authd.mjs refuses anything that is not one
      // token, and the refusal is the same single reply as every other.
      if (typeof user !== 'string' || typeof code !== 'string') { return send(res, 403, { error: 'recover-failed' }); }
      if (!claim(res, s)) { return; }
      const revoke = revokeAll === true ? 'all' : 'none';
      try {
        const t = await withAuthd((a) => recoveryUse(a, user, code, { revoke }), AUTHD_SPEND_TIMEOUT_MS);
        recordRecovery(user, revoke === 'all');
        await retire(s);
        rotate(res, s).ticket = { user, ticket: t.ticket, expires: t.expires };  // stays on the server, under a new id (F131)
        send(res, 200, { user });
      } catch (e) {
        s.replacing = false;
        if (away(e)) { return unavailable(res); }          // F210: says nothing about the user or the code
        // ONE reply for every refusal (V4-76, F143). The daemon's codes --
        // invalid, locked, user-disabled, not-permitted -- told anyone which
        // usernames exist and which are operators; the daemon logs which it was.
        send(res, 403, { error: 'recover-failed' });
      }
    },
  };

  // The URL of a request target that is a plain path, or null (F593, F600).
  // A target that names a host (`//x/..`, a backslash form, an absolute URI)
  // parses, and so does one with dot segments (`/x/../api/session`,
  // `/%2e/api/session`); each was then routed on a path that is not the one
  // a front end filtering by prefix saw. So the target must BE its own
  // normal form: what the parser makes of it is what was sent.
  const plainTarget = (raw) => {
    if (typeof raw !== 'string' || !/^\/(?![/\\])/.test(raw)) { return null; }
    let u;
    try { u = new URL(raw, 'http://x'); } catch { return null; }
    const q = raw.indexOf('?');
    return (u.pathname === (q < 0 ? raw : raw.slice(0, q))) ? u : null;
  };

  const server = http.createServer(async (req, res) => {
    try {
      // F588: a target that is not a URL (`//`) threw here and was answered
      // 500 `internal`, the site's own error, for a request that was wrong.
      // F593: and one that names another host is refused too. `//x/api/session`,
      // `/\x/...` and `http://other/api/session` all parsed, and were routed
      // on their pathname alone: a front end that filters by path prefix would
      // have seen a different path from the one served. Only a path is taken.
      const url = plainTarget(req.url);
      if (url === null) { return send(res, 400, { error: 'bad request' }); }
      if (!hostAllowed(req.headers.host, opt)) { return send(res, 421, { error: 'unknown host' }); }
      if (req.method === 'POST') {
        const origin = req.headers.origin;
        const self = `${opt.secure ? 'https' : 'http'}://${req.headers.host}`;
        if (origin !== self) { return send(res, 403, { error: 'cross-origin POST refused' }); }
      }
      const route = api[`${req.method} ${url.pathname}`];
      // V4-133, F216: the API is for the site's own pages. A browser leaves
      // the SameSite=Strict cookie out of a navigation that another site
      // started, so a link there to an API route arrived looking like a new
      // visitor, was answered with a new cookie, and the browser stored it
      // over the logged-in one: any page on the web could log a visitor out
      // with a link. Sec-Fetch-Site is the browser's own word for where a
      // request came from, and page script cannot set it; `none` is the
      // address bar or a bookmark. A client that sends no such header is not
      // a browser on a secure origin, and has no cookie to lose this way.
      const from = req.headers['sec-fetch-site'];
      if (route && from !== undefined && from !== 'same-origin' && from !== 'none') {
        return send(res, 403, { error: 'cross-site request refused' });
      }
      // `await`, so a route's rejection lands in the catch below. Without it
      // (F136) the rejection escaped this handler, and Node ended the process
      // on it: one POST of a malformed body stopped the site.
      if (route) {
        const s = session(req, res);
        // F456: the cookie names a session another tab's login, signup or
        // recovery just replaced. No Set-Cookie, so the new one stands.
        if (s === null) { return send(res, 409, { error: 'session replaced' }); }
        return await route(req, res, s);
      }
      if (req.method !== 'GET') { return send(res, 405, { error: 'method' }); }
      if (url.pathname === '/') { res.writeHead(302, { Location: '/login.html' }); return res.end(); }
      for (const [prefix, root] of Object.entries(ROOTS).sort((x, y) => y[0].length - x[0].length)) {
        if (!url.pathname.startsWith(prefix)) { continue; }
        const path = normalize(join(root, url.pathname.slice(prefix.length)));
        if (!path.startsWith(root + sep) || !MIME[extname(path)]) { break; }
        // The timing page only for the tool that asked for it (V4-279, F455).
        // It acts on load (`#invite=…&auto=1`): enrolls, logs in and deletes
        // a key, and its signup rotates the visitor's session away, so a link
        // to it logged a visitor out -- what V4-133 closed for the API
        // routes. Compared as a resolved, lower-cased path: a filesystem that
        // ignores case serves `/Timing.html` as the same file.
        if (!opt.onTiming && TIMING_FILES.has(path.toLowerCase())) { break; }
        try { return send(res, 200, await readFile(path), MIME[extname(path)]); } catch { break; }
      }
      send(res, 404, { error: 'not found' });
    } catch (e) {
      // A refused body is the client's error; anything else is ours. If an
      // answer has started, or the body was dropped (status 0), the connection
      // is all there is left to end. (Not req.destroyed: every request is
      // destroyed once its body has been read.)
      if (res.headersSent || (e && e.status === 0)) { res.destroy(); return; }
      if (e && (e.status === 400 || e.status === 413)) { return send(res, e.status, { error: e.message }); }
      send(res, 500, { error: 'internal' });
    }
  });

  // The WebSocket to the daemon, proxied byte for byte after the upgrade
  // request -- Caddy's job in production.
  const REFUSED_UPGRADE_LINGER_MS = 1000;
  server.on('upgrade', (req, sock, head) => {
    // A target the URL parser refuses throws here, outside any request's
    // catch, and that ended the process too (F136); so does an upgrade when
    // neither daemon address was given.
    // From here on the socket is this handler's, and an 'error' nobody
    // listens for ends the process: a client that reset the connection after
    // reading a refusal did exactly that (V4-130, F213).
    sock.on('error', () => {});
    // F599: the upgrade is the second way in, and it took any target whose
    // path BEGAN /authd/v1 once parsed: `//x/authd/v1`, an absolute URI,
    // `/x/../authd/v1`, `/authd/v1evil`, and by any method. The daemon reads
    // only the query, so each upgraded. One path, by GET, as a path.
    const target = plainTarget(req.url);
    if (target === null || target.pathname !== '/authd/v1' || req.method !== 'GET' ||
        (!opt.authdWsUnix && !opt.authdWs)) { sock.destroy(); return; }
    // A page on another origin may not open the daemon's socket through this
    // site (V4-84, F160). A browser always sends Origin on a WebSocket; a
    // client that sends none is not a browser, and the cross-site concern is
    // a browser's. Behind Caddy, /authd/v1 never reaches this handler.
    const origin = req.headers.origin;
    if (!hostAllowed(req.headers.host, opt) ||
        (origin !== undefined && origin !== `${opt.secure ? 'https' : 'http'}://${req.headers.host}`)) {
      // end() closes only this side. A client that kept its own side open
      // held the socket for as long as it liked, so it is destroyed a second
      // later, long after the refusal has left (F213).
      sock.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      setTimeout(() => sock.destroy(), REFUSED_UPGRADE_LINGER_MS).unref();
      return;
    }
    const up = opt.authdWsUnix ? net.connect(opt.authdWsUnix) : net.connect(AUTHD_WS.port, AUTHD_WS.host);
    up.on('connect', () => {
      // Only what the upgrade needs goes to the daemon (V4-192, F271). Every
      // header used to be forwarded: the daemon reads at most 4,096 bytes of
      // upgrade request and closes on more, so a browser carrying large
      // cookies for this domain could not log in at all -- and this site's
      // own session cookie was sent to a peer with no use for it.
      let h = `${req.method} ${req.url} HTTP/1.1\r\n`;
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        if (WS_FORWARD.has(req.rawHeaders[i].toLowerCase())) { h += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`; }
      }
      up.write(h + '\r\n');
      if (head && head.length) { up.write(head); }
      up.pipe(sock); sock.pipe(up);
    });
    up.on('error', () => sock.destroy());
    sock.on('error', () => up.destroy());
    // When one side has closed, the other is not left open (F365). pipe()
    // ends the destination's writing side and stops reading the source: a
    // client that kept its own half open after the daemon had closed was
    // held, paused, for good -- even after the client itself went away,
    // since a paused socket never reads the end. One short-lived connection
    // each cost the site a descriptor until it had none. The second lets
    // what is already on its way arrive (the daemon's last frame, the
    // client's last request), as for a refused upgrade (F213).
    up.on('close', () => { setTimeout(() => sock.destroy(), REFUSED_UPGRADE_LINGER_MS).unref(); });
    sock.on('close', () => { setTimeout(() => up.destroy(), REFUSED_UPGRADE_LINGER_MS).unref(); });
  });

  // Loopback unless told otherwise; only the phone timing tool says otherwise.
  await new Promise((r) => server.listen(opt.port ?? 0, opt.host ?? '127.0.0.1', r));
  return { server, port: server.address().port, sessions };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let a;
  try { a = args(process.argv.slice(2)); } catch (e) { console.error(e.message); process.exit(2); }
  const pubImage = readFileSync(a['server-pub']);
  const invite = readFileSync(a['invite-file'], 'utf8').replace(/\r?\n$/, '');
  if (!invite) { console.error('server.mjs: the invite file is empty'); process.exit(2); }
  const { port } = await startSite({
    authdSite: a['authd-site'], authdWs: a['authd-ws'], authdWsUnix: a['authd-ws-unix'],
    serverId: a['server-id'], serverPub: pubImage, moduleDir: a['module-dir'], invite,
    port: a.port ? Number(a.port) : 0, secure: a.secure === true, trustProxy: a['trust-proxy'] === true,
  });
  console.log(JSON.stringify({ port }));
}
