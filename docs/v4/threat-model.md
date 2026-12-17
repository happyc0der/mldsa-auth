# Threat model — mldsa-auth as one site's login system (V4-1)

Scope: the deployment the owner intends. Browser → **Caddy** (TLS) →
**`mldsa-authd`** (this protocol) → local Unix socket → **the site** (Node.js),
on one VPS with root and systemd; an operator's CLI reaches the daemon through
an SSH tunnel to its loopback listener (`listen_port`, runbook step 11), not
through Caddy. Operators first, public end users second. Revised in V4-278
against the audit register (F452).

This document states what the post-quantum layer adds *inside* TLS, and —
more importantly — what it does not.

## Assets

| Asset | Where it lives | Loss means |
|---|---|---|
| Server identity secret key | `MLDSAEK1` envelope on disk; plaintext in daemon memory while running | Impersonate the site to every client; clients pin this key, so this is the worst single loss |
| Device secret keys | Operator laptop / browser IndexedDB, passphrase-sealed | Impersonate that user until the device is revoked |
| Session tokens | Store (as SHA-256) + the site's server-side session; the cookie holds only the site's session id | Ride an authenticated session until expiry or revocation |
| Login codes | Store (hashed), 60 s TTL | Exchange for a token, once, within the window |
| Recovery codes | Store (Argon2id) | Enroll a new device for that user |
| The store itself | `/var/lib/mldsa-authd/store.sqlite3` | Who may log in; the audit history |
| Audit log | `audit` table (MAC chain) + journald | Ability to detect and reconstruct an incident |

## Adversaries and what each gets

| Adversary | Gets | Stopped by |
|---|---|---|
| **Passive network, today** | Ciphertext only | TLS, and independently the record layer |
| **Passive network, recording for later ("harvest now, decrypt later")** | Nothing readable even after a CRQC, **provided ML-KEM-768 or X25519 holds** — except the handshake's identities and whether the login succeeded, which are in the clear and so only as safe as TLS's key exchange (F142) | The hybrid KEX — this is the reason the project exists — for what crosses the protocol's channel. What crosses only the site's HTTPS (recovery codes when shown and when typed, the invite, the session cookie, the login code's last hop) is as safe as TLS's key exchange: post-quantum only where it negotiates X25519MLKEM768 (V4-68, F137) |
| **Active network attacker inside TLS** (compromised CA, corporate MITM, hostile Wi‑Fi with a trusted root) | **CLI:** cannot impersonate the site: the client verifies a ServerHello signed by the **pinned** server key and rejects any other, and cannot impersonate a user without their device key. **Browser:** the page's code comes over that same TLS on every visit, so this attacker can serve code that never checks the pin and uses a key the user unlocks. Since V4-68 a genuine page logs in only with the key pinned at enrollment; that protects nobody once the page itself is the attacker's (F137) | CLI: mutual ML-DSA over a bound transcript, strictly stronger than TLS+password, and the main security argument for this design. Browser: TLS itself, with HSTS, CAA and certificate-transparency monitoring; the protocol cannot protect a page its attacker delivered |
| **Phishing site** | A user's client refuses to complete a handshake with any server that cannot sign as the pinned identity, and no login password exists. **Recovery codes are the exception**: a username and one code, given to a look-alike page, let its owner recover the account and enroll a device of their own, and the user's own devices stay enrolled (F453). **So is the CLI's pasted login code**: `authd_client login --state` binds the code to whatever state it is given, so a look-alike page that hands the user its own session's state at the real site takes a code that logs that session in (F511, open); the browser's page posts its own code in its own session and is not open to this | Pinned server identity (WebAuthn-style origin binding, by signature) |
| **Compromised Caddy** | Sees the protocol's bytes and can deny service; can lie about the client IP (rate limiting degrades); **cannot** read session contents, forge a handshake, or mint a token. It **does** see what the handshake carries in the clear: each logging-in device's handle, the server's id, and whether the login succeeded (F142), so the decoy flow and F135's floor hide nothing from it. **For browser users it can:** it serves the pages, so it can serve code that uses a key the user unlocks (F137) | The protocol runs end-to-end inside the proxied stream, for the CLI; nothing in this design, for the browser |
| **Compromised site process** (Node) | Can enroll devices for any non-operator user, read tokens it is given, revoke any non-operator device, and end or list any user's tokens and devices, operators' included (F419); with a uid that is also in `proxy_uids` it can state any client address (F420; `--check-config` warns of the shared uid since V4-306); it can no longer keep the administrative socket from being served by holding every local slot, one of which is the administrator's since V4-309 (F421), and it can lock a user's recovery, which only a store edit clears (F436). It **cannot** mint a token without a completed handshake, and cannot recover any device or server secret | Sockets are separated (`site.sock` vs `admin.sock`) with peer-uid checks; operator enrollment is impossible from the site's uid |
| **Stolen browser device, unlocked** | That user's sessions until revoked | Revocation; recovery codes; passphrase on the key blob |
| **Stolen backup / disk image / VPS snapshot** | The store (token *hashes*, not tokens) and the **encrypted** server key — useless without the credential, which lives outside `/var/lib`, **unless the image is of the whole disk of a host without a TPM**: there `systemd-creds` encrypts the credential with a host key on that same disk (`/var/lib/systemd/credential.secret`), and the image holds all three (F454; from systemd's documentation, not reproduced). A backup taken as step 12 says holds no credential | `MLDSAEK1` + systemd credential separation |
| **Root on the VPS** | Everything: the key is in process memory, the store is readable, the daemon can be replaced | Nothing in this design. Stated plainly; encryption at rest buys separation of backups and images, not resistance to root |
| **XSS on the site's origin** | Can drive the logged-in session, and can read wasm memory while a key is unlocked. **A script present when the passphrase is typed takes the key**: it reads the passphrase and the sealed blob from IndexedDB, which together are the key, usable anywhere until the device is revoked (F144). The pages clear the passphrase field when it is read, so a script that arrives later finds only the blob, for offline guessing | Login-code exchange keeps the *token* out of JS; the field cleared on read (V4-76); Argon2id slows offline guessing of a blob taken alone; none is a substitute for not having XSS |
| **Identity enumeration** | Little by probing: handles are 128-bit random and the responder's reply is uniform (decoy pin), in its bytes and, since V4-67, in the lookup's time (F135) — but on shared server-class hardware about one lookup in a hundred overruns the 10 µs floor (F288, open), and a known user's recovery refusal is tens of microseconds slower than an unknown user's (F156, open). An observer of the protocol's bytes is different: handles travel in the clear (F142). Usernames are the site's; the reference site's `/api/recover` revealed them until V4-76 (F143), and `/api/enroll` tells an invitation holder `user-exists` (F166) | V4-8 decoy flow + random handles + the pin's 10 µs time floor (50 µs in V4-67; 10 µs since V4-85, erratum 68; a lookup slower than the floor is not hidden, F151) |
| **Login flooding** | Denial of service, including from a page on another origin through the visitor's own browser (F417) | Per-address and global token buckets, a per-address connection cap and a replay ledger of `max_slots` entries — all implemented in V4-10b, keyed on the PROXY v2 address, and refusing with HTTP 429 before any signature is spent; the proxy forwards only same-origin or `Origin`-less upgrades (F417). Not on the operator's loopback listener, which has no address and is outside the limiter (F309, open). The limiter's table is sized from the rates at start since V4-308 (F338); only past its 16,384-entry ceiling, which `--check-config` warns of, does the table refuse before the rates. **What these do not stop** (V4-380; the row said the ledger was "sized to rate", and at the defaults 50 admissions a second for a 10 s timeout is 500 against 256): a sender with many addresses, every `/64` of one IPv6 `/48` being one, never meets a per-address limit and holds every connection slot with upgrades that then say nothing (F910, open Medium); and one enrolled device, whose completed logins are refunded, fills the replay ledger and has every other login closed until its entries expire (F911, open Medium). Both are availability only, and spec §18 states them |
| **Local unprivileged user or process** on the daemon's host | Can hold the loopback listener's slots so that browser logins are refused, and make the daemon sign ServerHellos without paying a token (F309, open Medium); can reach the reference site's loopback HTTP port, and choose its `X-Forwarded-For` there | Nothing in this configuration: whether a local user is an adversary is the owner's open question. Set `listen_port = 0` where operators use the browser, and keep the host to the services this deployment needs |

## Trust boundaries

1. **Browser ↔ Caddy** — TLS. Caddy is trusted for availability and for the
   client IP, not for confidentiality or authentication (the CLI does not pass
   through it: it uses an SSH tunnel to the loopback listener). A
   browser also trusts TLS, and so Caddy, for the page's code: whatever serves
   the page decides what runs where the key is unlocked (F137).
2. **Caddy ↔ daemon** — a Unix socket; the daemon verifies the proxy's uid
   (`SO_PEERCRED`) against an allowlist and requires a **PROXY protocol v2**
   preamble, which the proxy writes before the client is allowed to write a
   byte. A connection with no address, or an unverifiable one, is closed
   (fail closed). V4-2's S5 spike established that the stock Caddy binary can
   emit the preamble to a Unix upstream; the `X-Real-IP` arrangement the first
   draft of this document described was superseded by it and is not
   implemented (spec §7.2).
3. **Daemon ↔ site** — `site.sock` (0660, site's group) and `admin.sock`
   (0600, root). The site is a *trusted enroller* and a *token consumer*; it
   is never given key material.
4. **Daemon ↔ store** — same uid, same host; the store is the authority on who
   may log in, and every mutation is transactional and audited.
5. **Client device ↔ its key** — a passphrase-sealed envelope. On the browser
   this is the weakest link in the whole design and the enrollment page says so.

## What the PQ layer adds over "TLS + passwords", honestly

Adds: post-quantum confidentiality of the session against recorded traffic;
mutual authentication where the site never holds a secret that can impersonate
the user; phishing resistance by pinned server identity; device-bound
credentials with per-device revocation; no password database to leak.

Does **not** add: protection against a compromised endpoint, a compromised
site process, or root on the server; protection against traffic analysis
beyond record padding; anything about authorization once a session exists.
**For browser users, it does not add protection against whoever controls the
site's TLS:** the page's code arrives that way on every visit (F137, V4-68).
The CLI's code and pin are local, and it does not depend on TLS at all.

## Residual risks accepted for this deployment

Root compromise (no HSM); browser key storage without hardware backing;
browser users' trust in the page's code, which is trust in TLS, whose
certificates are classical signatures, so a future quantum computer able to
forge them could serve a page as the site (F137);
ML-KEM-768's relative youth (mitigated by the hybrid, which survives either
half failing); no clone detection for a copied browser key blob; single-agent
verification of the implementation until an external review is commissioned
(V4-14).
