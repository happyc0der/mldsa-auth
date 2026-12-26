# Deploying mldsa-authd

**Part I (steps 1–12), milestone A:** operators log in with `authd_client`
through an SSH tunnel. One host, systemd, root available for the install.
**Part II (steps 13–18), milestone B:** the same daemon opened to the public —
people enrolling and logging in from a browser, phones included, through your
site behind the TLS proxy. Do Part I first; Part II only adds to it.

**This runbook is rehearsed on every push.** CI's `rehearse` job runs on
Ubuntu 24.04 and Ubuntu 26.04 hosts with systemd, executes every command block
in steps 1–16 and 19–24 below
**as written** (`tools/rehearse_runbook.py`), and checks what each step says it
prints: a real operator login, a verified audit chain, the site's code
exchange reaching the daemon, and a journal with no plain identifier or
address in it. Where a step cannot be run literally — an editor, a
placeholder, the laptop end of a tunnel — the substitution is declared in that
tool with its reason, and CI fails if the runbook's text drifts from under it.
Its first run, in V4-99, found seven defects that stopped a deployment cold;
before then each piece had been checked on its own and the whole never had.
**What has not been checked is your machine**, nor steps 17 and 18 (another
host, a phone). Each step says what it should print, so you can tell a success
from a silence.

---

## 0. What you need

- A Linux host with systemd ≥ 250 (`systemd-analyze --version`) and root.
- A TLS proxy. Caddy is what `deploy/Caddyfile.example` is written and tested
  for; anything that speaks **PROXY protocol v2 to a Unix upstream** works.
  **Caddy 2.10 or later (built with Go 1.24 or later)** for post-quantum
  `X25519MLKEM768` TLS 1.3 key exchange (recovery codes cross TLS; `proxy_protocol`
  in an upstream transport was added in 2.7, so older Caddy 2.7–2.9 builds parse
  this file without enabling `X25519MLKEM768`). A distribution's own package can be older — Ubuntu 26.04 ships 2.6.2,
  whose `caddy validate` refuses this Caddyfile with `unrecognized
  subdirective proxy_protocol` (V4-99) — so install from Caddy's own apt
  repository (caddyserver.com/docs/install), which also creates the `caddy`
  user and unit the steps below assume. CI tests 2.10.2.
- A **synchronized UTC clock** (`chrony` or `systemd-timesyncd`): verify
  `timedatectl status` reports `System clock synchronized: yes`. The daemon's
  unit orders after `time-sync.target`, because login code, token, ticket, and
  recovery lockout expiry timestamps all rely on the wall clock (spec §12). On
  stock Ubuntu, `time-sync.target` only waits for NTP sync if
  `systemd-time-wait-sync.service` (or `chrony-wait.service`) is enabled.
- **Host firewall**: expose only TCP 80/443 and SSH externally. Never expose
  TCP 9080 (site app), TCP 8443 (optional loopback tunnel listener), or TCP 2019
  (Caddy admin API, disabled in `deploy/Caddyfile.example`).
- A build host — the same machine is fine — with these packages (V4-302,
  F518; the CI runners have them preinstalled, so nothing there notices one
  missing): `cmake` (3.20 or later) `gcc` (or `clang`) `make` `git` `file`
  `binutils` `curl` `ca-certificates` `openssl` `python3`, and a supported
  **Node.js LTS** (20, 22, or 24 — not Ubuntu 24.04's EOL Node 18 package) for
  Part II's site. On Ubuntu: `sudo apt-get install cmake gcc make git file
  binutils curl ca-certificates openssl python3 nodejs` (on Ubuntu 24.04,
  install Node.js 20/22/24 LTS from NodeSource or official binaries instead of
  the distro `nodejs` package). A build path with
  spaces works: libsodium, whose libtool cannot handle them, is then built
  under `$TMPDIR` or `~/.cache/mldsa-auth` instead (V4-302 corrected this
  sentence, which said such a path could not build).
- **Encrypted swap, or none** (F512): a host decision, made when it is
  provisioned. Argon2id's working memory during the daemon's unseal is not
  locked memory, and step 9 explains why it matters.
- **The source, at a commit of `main` whose CI and nightly runs passed.**
  No release tag includes the daemon yet (`v2.0.0` is the library and the
  demo); clone `https://github.com/happyc0der/mldsa-auth` into
  `/opt/build/mldsa-auth` and check out that commit (V4-302, F521).

## 1. Build

Release, with a **named** CPU target. Never `auto`: that is `-march=native`,
and a binary built on one machine can fault with an illegal instruction on
another of the same family.

```bash
cd /opt/build/mldsa-auth
cmake -S . -B build-release \
      -DCMAKE_BUILD_TYPE=Release \
      -DMLDSA_OQS_OPT_TARGET=x86-64-v3
cmake --build build-release -j"$(nproc)"
```

`x86-64-v3` covers anything from roughly 2015 onward (AVX2). If your VPS is
older or you do not know, use `generic` — it gives up liboqs's AVX2 backends
and works everywhere. **On arm64** `x86-64-v3` fails at configure, in
liboqs, with `unknown value 'x86-64-v3' for '-mcpu'` (V4-302, F521): name an
arm64 core instead, such as `neoverse-n1` for most arm64 VPS hosts, or use
`generic`.

**Offline or air-gapped?** Fetch the dependencies once on a networked machine
and carry the cache over; every hash and commit pin is still enforced:

```bash
sh deploy/fetch-deps.sh /opt/mldsa-deps        # networked machine, once
# carry /opt/mldsa-deps across, then, AS THE USER WHO WILL BUILD:
chown -R "$(id -un)" /opt/mldsa-deps
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release \
      -DMLDSA_OQS_OPT_TARGET=x86-64-v3 -DMLDSA_DEPS_CACHE=/opt/mldsa-deps
```

(V4-302, F519: the line ended `...`, which pasted as written built a Debug,
`auto` tree with only a warning.)

The `chown` is not housekeeping. git refuses to read a repository owned by
another user, so a cache fetched as you and built as root stops the build
dead — the configure step says so by name and tells you this command, but it
is cheaper to get right the first time. What is checked, and when (V4-290,
F484), none of it relaxed by being offline: on every configure, the cache
holds the pinned liboqs commit, the populated liboqs tree holds it too, and
the two SQLite source files compiled are the pinned amalgamation's; when an
archive is first unpacked, it matches its hash, so a cache that has drifted
is refused before anything is unpacked. The libsodium tree, once built, is
not checked again: an archive changed after the first configure is not
re-read until the tree that unpacked it is deleted.

## 2. Check what you built

```bash
tools/audit/check_hardening.sh build-release --require
tools/check_backend_symbols.sh build-release
```

On x86_64 builds configured with `-DMLDSA_OQS_OPT_TARGET=generic`, pass
`--expect c` to `tools/check_backend_symbols.sh build-release --expect c`
(the default expects an optimized assembly backend).

The first must end `OK: every discovered executable carries the full hardening
set [Linux]`. On macOS it would pass on three properties out of five — RELRO
and BIND_NOW do not exist in Mach-O — so this check means what it says only
here.

## 3. Install

```bash
sudo cmake --install build-release --prefix /usr/local --component mldsa-authd
```

Installs `mldsa-authd`, `authd_admin`, `authd_client` into
`/usr/local/bin/`, and the unit, the audit unit and its timer (step 12), and the
config and Caddyfile examples into `/usr/local/share/mldsa-authd/`.

## 4. The service user and its directories

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mldsa-authd
sudo install -d -o mldsa-authd -g mldsa-authd -m 0700 /var/lib/mldsa-authd
sudo install -d -o mldsa-authd -g mldsa-authd -m 0700 /var/lib/mldsa-authd/backups
sudo install -d -o root -g mldsa-authd -m 0750 /etc/mldsa-authd
```

`/etc/mldsa-authd` is group `mldsa-authd` because the daemon runs as that user
and must read its configuration there (step 7); a 0700 root directory stops it
at start with `authd.conf: io (Permission denied)` (V4-99). Nobody else needs in: the credential in
it is read by systemd, as root.

`/run/mldsa-authd/` is **not** created here: systemd's `RuntimeDirectory=`
makes it at start and removes it at stop, so a crash never leaves a stale
directory with the wrong mode.

Add the proxy's user to the daemon's group so it can reach the 0660 socket
(Caddy usually runs as `caddy`), and, for Part II, the site's user so it can
reach `site.sock` (the reference site runs as `www-data`):

```bash
sudo usermod -aG mldsa-authd caddy
sudo usermod -aG mldsa-authd www-data
```

The group lets them reach the sockets in `/run/mldsa-authd/` (0750); each
socket still checks the peer's uid against its own allowlist. A running process
keeps the groups it started with, so a proxy that is already running must be
**restarted**, not reloaded, before it can use this (step 10).

## 5. Create the identity and the store

```bash
sudo -u mldsa-authd authd_admin init \
     --dir /var/lib/mldsa-authd \
     --server-id authd \
     --passphrase-file /var/lib/mldsa-authd/pass
```

Prints four paths and a NOTE. **`server.pub` is what every client pins** —
copy it to your operators now; a client that does not pin it will accept any
server (spec §4).

`init` refuses to run if a key (`server.ek` or `server.pub`), store or
passphrase file already exists, names which, and writes nothing. That is deliberate: re-running it against an existing store would
re-derive the audit key and silently break the chain.

## 6. Move the passphrase into a credential, and delete the plaintext

**First, the offline copy.** There is no escrow and no recovery path: without
the passphrase `server.ek` and the store cannot be opened, here or on any
other host (step 24), and the last command of this step destroys the only
plaintext of it. It is 32 random bytes, not something to type, so print it in
a form that can be written down or stored:

```bash
sudo base64 /var/lib/mldsa-authd/pass
```

One line of 44 characters ending in `=`. Keep it somewhere that is not this
host and not beside the copies of step 12, and clear it from the terminal's
scrollback; the command holds no secret, its output does. `base64 -d` turns
the line back into the file (step 24).

Then the credential, and only then the deletion:

```bash
sudo systemd-creds encrypt --name=passphrase \
     /var/lib/mldsa-authd/pass /etc/mldsa-authd/passphrase.cred
sudo chmod 0600 /etc/mldsa-authd/passphrase.cred
sudo shred -u /var/lib/mldsa-authd/pass
```

Where the host has a TPM, `systemd-creds` binds the credential to it, and in
every case to this host: `passphrase.cred` opens nowhere else, which is why
the line you printed above is the copy that matters. Note three operational
details (DEPLOY-18): (1) run `systemd-creds encrypt` under `umask 077` (or keep
`passphrase.cred` inside a root-only `0700` directory such as
`/etc/credstore.encrypted/`); (2) `shred -u` does not guarantee erasure on SSDs,
copy-on-write filesystems, or journaled disks — stage `pass` on `tmpfs` if
disk remanence matters; and (3) firmware/kernel/PCR updates can make a
TPM-bound credential unreadable, in which case you recover from the offline
base64 copy printed above (`step 24`).

## 7. Configure

```bash
sudo install -o mldsa-authd -g mldsa-authd -m 0600 \
     /usr/local/share/mldsa-authd/authd.conf.example /etc/mldsa-authd/authd.conf
sudo -e /etc/mldsa-authd/authd.conf      # set site_uids and proxy_uids
```

The file is the service user's, mode 0600, because the daemon reads it as that
user. It cannot change it: the unit's `ProtectSystem=strict` makes `/etc`
read-only to the service.

**`--check-config` runs at every start, not here.** It checks that the key,
its passphrase and the socket directories exist, that the key and the
passphrase are the service user's alone, and two of those — the
credential in `/run/credentials/mldsa-authd.service/` and `/run/mldsa-authd/`
itself — exist only while systemd is starting the service. Run by hand at this
point it can only fail (`key_passphrase_file … does not exist`, exit 3;
V4-99). So the unit runs it as `ExecStartPre=`, where they do exist, and a
configuration it refuses stops the start with the reason in the journal.
Step 9 reads what it resolved.

`site_uids` must be the uid your site process runs as: `id -u www-data`.
`proxy_uids` must be the proxy's: `id -u caddy`.

The same line ends with `log_identities=` and `log_client_ip=`. The example sets
`hashed` and `prefix`, which is what Part II wants; an operators-only deployment
may prefer `full` for both, and nothing else changes (step 15 says what each
setting writes).

**The daemon reads this file once, at start.** There is no reload:
`systemctl reload mldsa-authd` is refused by systemd (the unit defines none),
and a `SIGHUP` sent by hand is logged as `warn event=sighup-ignored` and
changes nothing. `sudo systemctl restart mldsa-authd` applies a change
(step 22 does one).

On shared server hardware where the store lookup's 99th percentile exceeds the
default 10 µs pin-lookup floor, run `bench_decoy` on the target host and raise
`pin_floor_us` (10..1000 µs) to cover it (F288). `max_rotations_per_day`
(default 16, range 0..1000; `0` disables) bounds per-handle rotation store
growth (F644).

## 8. Install the unit

```bash
sudo cp /usr/local/share/mldsa-authd/mldsa-authd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/mldsa-authd.service
sudo systemd-analyze security mldsa-authd.service
```

`verify` should print **nothing**. It exits 0 either way — an unknown directive
is only a warning — so the absence of output is the signal, not the status.
`security` should report an exposure level around **1.7**.

**If you raised `max_slots`,** raise `LimitMEMLOCK` with it: the requirement is
`page × 10 × max_slots`, where the page is what `getconf PAGESIZE` prints. The
table is for x86_64's 4 KiB pages. **On arm64, check the page first:** a 16 KiB
page needs four times these figures and a 64 KiB page sixteen times, so the
default 256 slots need `LimitMEMLOCK=64M` or `256M` there.

| `max_slots` | x86_64 4 KiB | arm64 16 KiB | arm64 64 KiB |
|---|---|---|---|
| 256 (default) | 10 MiB (`32M`) | 40 MiB (`64M`) | 160 MiB (`256M`) |
| 1024 | 40 MiB (`64M`) | 160 MiB (`256M`) | 640 MiB (`768M`) |
| 2048 | 80 MiB (`128M`) | 320 MiB (`384M`) | 1280 MiB (`1536M`) |
| 4096 (ceiling) | 160 MiB (`256M`) | 640 MiB (`768M`) | 2560 MiB (`3G`) |

To override `LimitMEMLOCK` without editing the installed unit file (for
example on an arm64 kernel with 16 KiB or 64 KiB pages, DEPLOY-07), use a
systemd drop-in (`sudo systemctl edit mldsa-authd`):

```text
[Service]
LimitMEMLOCK=64M
```

## 9. Start it

```bash
sudo systemctl enable --now mldsa-authd
journalctl -u mldsa-authd -n 30
```

The unit is `Type=notify`: `systemctl` returns once the daemon says it is
ready — key unsealed, every listener bound — not when the process starts.
First in the journal is `--check-config`'s line of resolved settings
(step 7). **Read its `proxy_protocol=` field.** If it says `none`, your
proxy-facing listener has no client address and the rate limiter is off — which
is a passing check and a broken deployment (audit finding F63). Then you want
`event=started`, one `event=listening-*` per configured listener, and
`event=memlock-limit`. **If `memlock-limit` is at `warn`**, the limit is below
the requirement and the daemon's secrets can be swapped to disk — fix
`LimitMEMLOCK` and restart. Nothing else reports this: libsodium hands back
unlocked memory without an error. **Run the host with encrypted swap, or
none** (V4-299, F512): the locked regions cover the keys, but Argon2id's
working memory during the unseal at start is ordinary memory, from which the
envelope key can be recomputed until the KDF clears it as it ends (V4-305).

`event=fd-limit` is the same check for open files: the daemon needs
`max_slots + max_local_slots + 32` of them and raises its own soft limit to
that, so with systemd's defaults the line is at `info` whatever `max_slots`
is. **At `warn`** the hard limit is below the `need=` it prints, and standard
error says so with the numbers: set `LimitNOFILE=` in the unit to at least
that and restart. Until then the daemon holds fewer connections than
`max_slots` (the same line on standard error says how many) and refuses the
rest with `accept-refused-no-slot`; `authd_admin` keeps working.

**If it does not start because the configuration, the key or the passphrase
is refused** (exit 2 or 3), `RestartPreventExitStatus=2 3` stops retries on
the first failure from the daemon itself (without repeating the 256 MiB
Argon2id unseal), and `StartLimitIntervalSec=20` with `StartLimitBurst=5`
bounds `ExecStartPre=` or crash loops to five starts in 20 seconds (since
V4-385/V4-391, F273/DEPLOY-04): once exceeded it enters state `failed` and
appears in `systemctl --failed`. Read the
reason in `journalctl -u mldsa-authd -n 20`, fix the file, run
`sudo systemctl reset-failed mldsa-authd`, and start it again. Also confirm
`timedatectl status` reports `System clock synchronized: yes` (DEPLOY-06) and
that `journalctl -u mldsa-authd` shows `event=memlock-limit` at `info` rather
than `warn` (on arm64 16/64 KiB kernels, raise `LimitMEMLOCK` via step 8's
drop-in).

**`event=store-created` must not be there.** Step 5's `init` made the store,
so a daemon that says it created one — the journal also has
`created a new, empty store (no store was there)` with the path — found
nothing at `store_path` and is serving an empty store beside your real one:
every login will be refused as an unknown user. There are two causes:
`store_path` names the wrong place, or it is right and the real store is not
there (a restore whose copy never ran). Stop the daemon, and correct
`store_path` or restore the store (step 12). The file it made is empty only
until someone signs up: before removing it (and its `-wal` and `-shm`), look
with `authd_admin list-users` and `audit-tail` while it still runs, and if
anything was written, take a `backup` of it first (V4-276, F442). The same
line after any later restart means the same thing.

## 10. The proxy

```bash
sudo cp /usr/local/share/mldsa-authd/Caddyfile.example /etc/caddy/Caddyfile
sudo -e /etc/caddy/Caddyfile          # set your real hostname
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl restart caddy
```

The hostname is in that file twice: as the site address, and in the
`header Origin https://...` line, which is the only Origin whose pages Caddy
lets through to the daemon. Set both, or every browser login is answered 403
by Caddy (a native `authd_client` sends no Origin and is not affected).

`restart`, not `reload`: a reload keeps the process, and with it the groups it
started with, so Caddy would not yet be in `mldsa-authd` (step 4) and could
not reach the socket. `deploy/Caddyfile.example` also sets `admin off`
(DEPLOY-01), disabling Caddy's unauthenticated `127.0.0.1:2019` admin API —
so `systemctl restart caddy` is required after every Caddyfile edit, and
`127.0.0.1:2019` should refuse connections. Confirm post-quantum TLS
(`X25519MLKEM768`) with step 17's `openssl s_client` check after bringing TLS
up (DEPLOY-09).

`proxy_protocol v2` in the upstream transport is load-bearing: without it the
daemon has no client address and refuses every connection (Req 12).

## 11. Enrol yourself and log in

On your laptop:

```bash
authd_client keygen --dir ~/.mldsa --passphrase-prompt
```

It asks at the terminal, twice, with nothing echoed, and refuses a passphrase
the policy calls weak — at least 12 characters, not a common password, not
predictable — saying why in the words the browser uses. (`--passphrase-file`
works too, for a script, and is held to the same policy; a file holding a
person's passphrase is a copy of it at rest, so prefer the prompt.)

Send the printed handle and `<handle>.pub` to the server. There:

```bash
sudo authd_admin enroll-operator \
     --socket /run/mldsa-authd/admin.sock \
     --user you --handle <handle> --pub <handle>.pub --label "laptop"
```

The command prints the fingerprint of the key it is about to enrol. `authd_client
keygen` prints the same 64-digit fingerprint on stderr (`fp=...` and
`--expect-fp ...`) when the key is made; a `.pub` file that travelled is not
signed by anything, so compare that value with the one printed at `keygen`
(or recompute it with `tail -c 1952 <handle>.pub | sha256sum`, or
`shasum -a 256` on macOS),
or pass yours as `--expect-fp` and a different key is not sent (since V4-380;
step 21 has the whole procedure).

**Enrol operators before the site opens sign-up.** An account's role is fixed
when the account is made, and no command removes an account or changes its
role: if somebody signs up on the site as `you` first, `enroll-operator
--user you` answers `role-mismatch` from then on, and you choose another
name (F909). A site can also refuse the names it keeps for operators.

Back on the laptop, through an SSH tunnel to the loopback listener:

```bash
ssh -L 8443:127.0.0.1:8443 your-vps
authd_client login --handle <handle> --key ~/.mldsa/<handle>.ek \
    --passphrase-prompt --server-id authd \
    --server-pub ./server.pub --port 8443
```

A 43-character base64url login code means the whole path works. Note: `--state`
on `authd_client login` and `rotate` binds the code to an external session
value and is for operators and testing only — never pass a `--state` supplied
by an untrusted page (F511).

## 12. Backups, and proving they are intact

```bash
sudo authd_admin backup \
     --socket /run/mldsa-authd/admin.sock \
     --path /var/lib/mldsa-authd/backups/$(date +%F).sqlite3
```

The daemon never writes over a file: a second backup to a name that exists
is refused, and so is one to a directory that is not there or that the
service may not write to. It has one word for all of these, `internal`, so
look at the path first. Do not give it a path under `/tmp` or `/var/tmp`:
the unit runs the daemon with those two directories of its own
(`PrivateTmp=yes`), so the backup is written, the answer is `OK`, the file
is not where you look for it, and it is deleted when the service stops.
`authd_admin` warns of such a path (V4-332). Nor under `/run` (or
`/var/run`, which is the same directory): the
service's own directory there is writable, and systemd removes it whenever
the service stops or restarts, so a backup taken there before an upgrade is
gone at the upgrade's restart. The tool warns of that too (V4-333). Nor
under `/dev/shm`, which the daemon can also write under this unit and
which is memory: a backup there is gone when the host restarts (measured in
this runbook's rehearsal, V4-335; warned of since V4-336). Any other place
outside `/var/lib/mldsa-authd` is read-only to the daemon under this unit
(`ProtectSystem=strict`) and is answered `internal`, even a directory the
service user owns: to keep a backup on another volume, copy the finished
file there yourself. For a second backup on the same day (before an
upgrade, say) give it another name, such as `$(date +%F-%H%M).sqlite3`.

The tool waits up to ten minutes for a backup (since V4-311; every other
command, ten seconds). Since V4-400 (F549), the daemon copies the store
incrementally across event-loop turns using SQLite's online backup API (64
pages per turn), resetting the finished file from `WAL` to `DELETE` mode and
fsyncing both the file and its parent directory before answering `OK`. Other
site and `authd_admin` requests keep being served while the backup advances;
a second concurrent `BACKUP` is refused with `ERR code=busy`, and a client
disconnect or `systemctl stop` aborts the in-flight job and removes the
partial file. The daemon continues to send `WATCHDOG=1` between turns.

`admin.sock` answers root only (`admin_uids = 0`, spec §16), so these are
plain `sudo`. As any other user the socket's own permissions stop the
connection first, and the tool says `cannot-connect` and, since V4-276, why:
the directory cannot be entered, the socket may not be written, or nothing is
listening (F445). Only the service user itself gets past them, and the daemon
then closes the connection at accept: `io-error`, and that the daemon closed
without answering (V4-99, V4-101). `--path` must be absolute: the daemon
resolves it, not your shell, and writes it into `backups/` (step 4) as the
service user. The backup is 0600, like the store.

Verify the audit chain — on the live store or on any backup, with the daemon
running or stopped. The tool waits up to 5 s if the daemon is writing at that
moment. It opens only a store that exists: a mistyped `--store` fails as `io`
and creates nothing. A backup must sit in a directory the service user can
write to (`backups/` is one), because SQLite keeps its `-wal` and `-shm`
files beside the store; on read-only media it fails as `database-error`:

```bash
sudo systemd-run --quiet --wait --pipe --collect -p User=mldsa-authd \
     -p LoadCredentialEncrypted=passphrase:/etc/mldsa-authd/passphrase.cred \
     sh -c 'exec authd_admin audit-verify \
     --store /var/lib/mldsa-authd/store.sqlite3 \
     --key /var/lib/mldsa-authd/server.ek \
     --passphrase-file "$CREDENTIALS_DIRECTORY/passphrase" \
     --server-id authd'
```

The passphrase exists only as the encrypted credential (step 6), so the tool
runs the way the daemon does: as the service user, with systemd decrypting the
credential for it into `$CREDENTIALS_DIRECTORY`. The `sh -c` is what expands
that name: systemd's own `%d` is expanded only in unit files, and passed to
`systemd-run` it reaches the tool literally (V4-99).
Pointed at the daemon's own `/run/credentials/mldsa-authd.service/passphrase`
it is refused (`not-owned-by-this-user`), because outside the service that file
is not a credential delivered to it; and with the daemon stopped the file is
not there at all (V4-99).

It prints the head MAC and an entry count; both describe the same walk of
the chain, so they belong together even while the daemon is writing (since
V4-154). A chain that does not verify is reported as `FAILED at entry N: the
N−1 before it verify`. **Record the head MAC somewhere off
this host** — the chain detects tampering, but only if you have something to
compare against; that is the "second trust domain" spec §9.2 asks for.

Its exit code separates the two ways it can fail (since V4-112): **1** means
the store was read and the chain did not verify, or the store could not be
opened — treat it as an incident; **3** means the key or the passphrase file
it was given could not be used (missing, wrong modes, wrong passphrase), so
nothing was verified — fix the command and run it again.

The install ships a timer that does this every hour (V4-102). Install it, run
it once now, and read what it wrote:

```bash
sudo cp /usr/local/share/mldsa-authd/mldsa-authd-audit.service \
        /usr/local/share/mldsa-authd/mldsa-authd-audit.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/mldsa-authd-audit.service \
     /etc/systemd/system/mldsa-authd-audit.timer
sudo systemctl enable --now mldsa-authd-audit.timer
sudo systemctl start mldsa-authd-audit.service
journalctl -u mldsa-authd-audit -n 5 --no-pager
```

The journal shows `head=…` and `the audit chain verifies (N entries)`. A chain
that does not verify fails the unit, and `systemctl --failed` lists it.
Forwarding those lines off the host — your log shipper, or a mail on failure —
is what turns them into the second trust domain; the timer only guarantees
there is a line to forward. If your `server_id` is not `authd`, edit
`--server-id` in the audit unit to match.

The timer can fire while the store is moved aside during a restore (below)
or between the two moves of a passphrase change (step 23). The unit then
fails for that hour and `systemctl --failed` lists it: that is the timer
finding no store, not a chain that does not verify. Start the audit unit
once more when the step is finished, and read its line.

**Restoring.** First prove the backup, while the store it will replace is
still there. A backup the daemon was killed in the middle of writing has the
right name and is not a store, and so far nothing has been touched:

```bash
BACKUP=/var/lib/mldsa-authd/backups/YYYY-MM-DD.sqlite3    # the one to restore
sudo systemd-run --quiet --wait --pipe --collect -p User=mldsa-authd \
     -p LoadCredentialEncrypted=passphrase:/etc/mldsa-authd/passphrase.cred \
     sh -c 'exec authd_admin audit-verify \
     --store "$1" \
     --key /var/lib/mldsa-authd/server.ek \
     --passphrase-file "$CREDENTIALS_DIRECTORY/passphrase" \
     --server-id authd' sh "$BACKUP"
```

It must say `the audit chain verifies`, and the head MAC should be the one you
recorded for that backup. If it does not, stop here and choose another backup.

**A restore undoes what was done since the backup, revocations included.**
What is in the backup is what the daemon will believe. A device revoked after
it is a device again; a user disabled after it can log in; a device that
rotated away from a stolen key is back on the stolen one (and the device
itself is locked out, step 24). Nothing warns of any of this. So before you
go on, list what has happened since, from the store you are about to replace
if the daemon still answers, and from your own records if it does not:

```bash
sudo authd_admin audit-tail --socket /run/mldsa-authd/admin.sock --n 24
sudo authd_admin list-users --socket /run/mldsa-authd/admin.sock
```

Every `revoke-device` and `disable-user` since the backup has to be done again
after the restore (steps 20 and 21), before the service is reachable from
outside if any of them was for a stolen key. For a device that rotated away
from a stolen or superseded key after the backup, do **not** try to rotate
again (its old secret key is already overwritten): run `revoke-device` (step
21) and enrol a fresh key (step 11 for an operator, step 21 for a user).
Note that `audit-tail --n 24` returns **at most 24 events**: if more than 24
events occurred since the backup, older revocations, disables, and rotations
are omitted unless you page forward with `--after 0 --all` (F872, fixed in
V4-397) or consult your off-host logs and records too.

Then stop the service, move the old store and its write-ahead log aside, put
the backup in place and start it. The block does nothing while an earlier
restore's `.before-restore` copy is still there (V4-291, F488): run a second
time — another backup after the first proved wrong — it would have moved the
first backup over the only copy of the original store, and left the
original's log beside it.

```bash
if sudo sh -c 'ls /var/lib/mldsa-authd/*.before-restore' >/dev/null 2>&1; then
    echo "an earlier restore's .before-restore copy is still here: move it back, or keep it off this directory, first" >&2
else
    sudo systemctl stop mldsa-authd
    for f in store.sqlite3 store.sqlite3-wal store.sqlite3-shm; do
        sudo sh -c "[ ! -e /var/lib/mldsa-authd/$f ] || mv /var/lib/mldsa-authd/$f /var/lib/mldsa-authd/$f.before-restore"
    done
    sudo install -o mldsa-authd -g mldsa-authd -m 0600 "$BACKUP" /var/lib/mldsa-authd/store.sqlite3
    sudo systemctl start mldsa-authd
fi
```

Run `audit-verify` (above) on the restored store before you trust it. If the
daemon does not come up, the `install` failed on a full disk, or the backup
was the wrong one, stop it and move the three `.before-restore` files back to
their names: that is the store as it was. Then try another backup. Once a login has worked and the revocations are back, remove them:

```bash
sudo rm -f /var/lib/mldsa-authd/store.sqlite3.before-restore \
     /var/lib/mldsa-authd/store.sqlite3-wal.before-restore \
     /var/lib/mldsa-authd/store.sqlite3-shm.before-restore
```

**Moving the log aside is the restore.** The store runs in SQLite's WAL mode,
and after a crash — the usual reason to restore — the last transactions are in
`store.sqlite3-wal`, not in `store.sqlite3`. Left beside a restored file, that
log is replayed into it when the daemon opens it, so the "restored" store comes
back with everything since the backup: rehearsed (V4-100, F188), a user
enrolled after the backup was still there after a restore that only replaced
the file. If you are restoring to undo something — a device you did not
enrol — that is exactly what would survive. The same log is why the old store
is moved and not deleted (since V4-244): it holds the newest commits there
are, and until the backup has served a login it is the only other copy.

**What to keep off this host.** Everything above is on one disk. A backup in
`backups/` survives a bad day, not a lost host, and a store backup alone
restores nothing: three things have to exist somewhere else.

1. **The store backups.**
2. **`server.ek` and `server.pub`.** The store's audit chain is keyed from
   `server.ek`, and every client pins `server.pub`. A store restored beside a
   newly made key is refused at start (`audit-chain-corrupt`, since V4-151),
   and if you made a new key anyway every device would have to be enrolled
   again.
3. **The passphrase itself, offline** (step 6). `passphrase.cred` is no use
   elsewhere: `systemd-creds` encrypts it to this host.

`authd.conf` is worth keeping with them. Collect the files, then move the
directory to another machine by whatever you already trust for that:

```bash
sudo install -d -m 0700 /root/mldsa-authd-offhost
sudo cp -p /var/lib/mldsa-authd/server.ek /var/lib/mldsa-authd/server.pub \
     /etc/mldsa-authd/authd.conf /root/mldsa-authd-offhost/
sudo sh -c 'cp -p /var/lib/mldsa-authd/backups/*.sqlite3 /root/mldsa-authd-offhost/'
sudo ls -l /root/mldsa-authd-offhost
```

`server.ek` is sealed under the passphrase, so the copy opens nothing without
it; keep the two apart. The store backups are not encrypted: they hold user
ids, device labels and public keys — personal data, though no secret that
logs anyone in (tokens and codes are stored hashed). Take a new copy after
every backup you want to keep, and after step 23, which replaces `server.ek`.
Delete `/root/mldsa-authd-offhost` once you have verified the off-host copy
(DEPLOY-10). For automated daily local backups and 14-day retention pruning,
see `deploy/mldsa-authd-backup.service.example` and
`deploy/mldsa-authd-backup.timer.example` (you still need to ship copies off
this host).
Step 24 is the way back.

---

# Part II — public users

The daemon does not change. What changes is who reaches it: people, in a
browser, often on a phone behind a carrier's shared address, whose identifiers
are personal data. Six steps, in order.

## 13. Build the browser module

On the build host, with **Emscripten 6.0.9 exactly** (configure refuses any
other version — the module's claim is that it reproduces the native
known-answer test byte for byte):

```bash
cd /opt/build/mldsa-auth
emcmake cmake -S . -B build-wasm -DCMAKE_BUILD_TYPE=Release
cmake --build build-wasm -j"$(nproc)"
ctest --test-dir build-wasm
```

`ctest` must report all 3 passed — `100% tests passed out of 3`, which older
CMake (Ubuntu 24.04's 3.28) writes as `100% tests passed, 0 tests failed out of
3` (V4-103): the two known-answer tests
and the module gates (its exact export list, and no filesystem or dynamic
code). The result is `build-wasm/web/mldsa_client.{mjs,wasm}`, about 300 KB together (V4-13d: 288,109 + 13,169 bytes).

## 14. The site

The page runs the client; **your site** decides who may have an account and
turns a login code into a session. `examples/site-node/server.mjs` is a
complete reference — `node:http`, no dependencies — and it is what the tests
drive in a real browser. Use it, or hold your own site to the same nine rules:

1. **A fresh `state` per login**, kept in the visitor's server-side session and
   put in the WebSocket URL; `EXCHANGE` must present it (spec §7.1, Req 5), so a
   code cannot be replayed into someone else's session.
2. **The login code arrives in a POST body on your own origin** — never in a
   URL, so never in a proxy log, a `Referer` or history (spec §14).
3. **Every POST must carry your `Origin`**, on a session cookie that is
   `HttpOnly; SameSite=Strict; Secure` and named with the `__Host-` prefix, so
   that no other host under your domain can set it.
4. **The token stays on the server.** Page script never sees it.
5. **A new session id at every change of privilege:** a login, a signup, a
   recovery. Drop the old id with everything it held (session fixation, audit
   F131).
6. **A bounded session table.** Expire idle sessions, remove a session at
   logout, and cap the sessions nobody has logged into, evicting the least
   recently used (audit F132). Evict last the ones that hold a recovery
   ticket or a pending signup: their visitor cannot simply start again
   (audit F215).
7. **New recovery codes need a login, not only a session.** Have the page log
   in again (device key and passphrase) and send that login's code; mint the
   codes only if `EXCHANGE` says it is the session's own user (V4-62).
8. **Refuse an API request that another site started.** A browser leaves a
   `SameSite=Strict` cookie out of a navigation begun elsewhere; answer one
   with a new session cookie and any link on the web logs your visitor out.
   Refuse API requests whose `Sec-Fetch-Site` is present and is neither
   `same-origin` nor `none`, before making a session, and have your proxy
   pass the header through (audit F216).
9. **Ask the daemon before you act on a session.** A session in your table
   says who logged in, not who may still act: `VERIFY` the session's token
   before anything that needs a logged-in person, and end the session when
   the daemon refuses it. You may remember a good answer for at most 30
   seconds (spec §10.3). Without this, step 20's "stops logging in at once" is
   true of new logins only, and a disabled user keeps the session they have.
   The reference site asks at `/api/me`, and each of its actions is itself
   a request to the daemon; what
   `/api/session` reports as `user` is what its table holds, for the page to
   display, and is not a check (audit F871).

The reference site, installed and started as the site's user:

```bash
sudo install -d -o root -g root -m 0755 /opt/mldsa-site/examples /opt/mldsa-site/module
sudo cp -r web /opt/mldsa-site/web
sudo cp -r examples/site-node /opt/mldsa-site/examples/site-node
sudo cp build-wasm/web/mldsa_client.mjs build-wasm/web/mldsa_client.wasm /opt/mldsa-site/module/
sudo install -o root -g root -m 0644 /var/lib/mldsa-authd/server.pub /opt/mldsa-site/server.pub
sudo install -d -o www-data -g www-data -m 0700 /etc/mldsa-site
head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | sudo install -o www-data -m 0600 /dev/stdin /etc/mldsa-site/invite
sudo -u www-data node /opt/mldsa-site/examples/site-node/server.mjs \
     --authd-site /run/mldsa-authd/site.sock \
     --server-id authd --server-pub /opt/mldsa-site/server.pub \
     --module-dir /opt/mldsa-site/module \
     --invite-file /etc/mldsa-site/invite --port 9080 --secure --trust-proxy
```

The site gets its own copy of `server.pub` and its own directory for the
invite because the daemon's are closed to it: `/var/lib/mldsa-authd/` is 0700
and `/etc/mldsa-authd/` admits only the daemon's group. Pointed at the
daemon's copy, the site stops at start with `EACCES … server.pub` (V4-99).
`server.pub` is public — every client pins it — so a world-readable copy is
fine; the invite is a secret, so its directory is the site user's alone.

It prints `{"port":9080}`. Run it under your process manager — an example
hardened unit is provided at `deploy/mldsa-site.service.example` (DEPLOY-10).
Keep the layout:
the server finds `web/` two directories above itself, as it does in the
repository. It stops at start, naming the word, on any flag it does not know,
a flag given twice or without its value, and a missing `--authd-site`,
`--server-id`, `--server-pub`, `--module-dir` or `--invite-file` (V4-279,
F457): a misspelled `--authd-site` used to start a site that answered every
login with 503, and there is no `--invite` flag to put the secret, or its
path, on the command line. `web/pages/timing.html` is copied with the rest
and not served: only `tools/phone_timing.mjs` starts a site that serves it
(F455).

- **`--secure` is not optional behind TLS.** The browser sends
  `Origin: https://…`, and without the flag the site expects `http://` and
  refuses every POST as cross-origin — sign-up, login, everything — while
  the pages still load.
- **`--trust-proxy` belongs behind Caddy and nowhere else.** The recovery
  route is rate-limited per client, keyed on the RIGHTMOST `X-Forwarded-For`
  entry, the one the proxy added; everything to its left is the client's
  (F159). Without a proxy in front even that entry is the client's, so
  leave the flag off and the key is the TCP peer.
  It also tells the site that the proxy has already matched its name: without
  it the site serves only an IP address or `localhost` as the `Host`, and
  answers 421 to `authd.example.com` (V4-88, F177, against DNS rebinding).
- **The invite is the reference site's stand-in for your account check.**
  Whoever holds it can create an account, but not join an existing one: a
  signup enrolls `via=signup`, which the daemon refuses for a known user
  (F145). A real site uses what it already trusts, such as a verified
  e-mail. It is read from a file because argv is
  visible to every process on the host.
- `site_uids` in `authd.conf` must be this process's uid (step 7).

`deploy/Caddyfile.example` already routes `/authd/v1` to the daemon and
everything else to `127.0.0.1:9080`, under the Content-Security-Policy the
pages need. Keep `'wasm-unsafe-eval'` — the module cannot compile without it —
and add nothing looser: there is no inline script anywhere. So the command
above passes neither `--authd-ws` nor `--authd-ws-unix`: they are for running
the site without a proxy (F459).

## 15. The journal

For public users a device handle, a user id (often an e-mail address) and a
client address are personal data, and the journal is usually kept longer and
read more widely than the store. `authd.conf.example` sets:

```
log_identities = hashed
log_client_ip  = prefix
```

| Setting | The journal carries |
|---|---|
| `log_identities = full` | `id=alice@example.org` |
| `log_identities = hashed` | `idh=3f09c2d18a7be641` — a keyed pseudonym, stable across restarts |
| `log_identities = off` | nothing |
| `log_client_ip = full` | `src=203.0.113.77` |
| `log_client_ip = prefix` | `src=203.0.113.0/24` (IPv6: `/48`) |
| `log_client_ip = off` | nothing |

`--check-config` prints both (step 9). To find one person's lines, compute
their pseudonym — it needs the server passphrase, which is exactly who should
be able to:

```bash
sudo systemd-run --quiet --wait --pipe --collect -p User=mldsa-authd \
     -p LoadCredentialEncrypted=passphrase:/etc/mldsa-authd/passphrase.cred \
     sh -c 'exec authd_admin pseudonym \
     --store /var/lib/mldsa-authd/store.sqlite3 \
     --key /var/lib/mldsa-authd/server.ek \
     --passphrase-file "$CREDENTIALS_DIRECTORY/passphrase" \
     --server-id authd --id alice@example.org'
journalctl -u mldsa-authd | grep -F 'idh=3f09c2d18a7be641'
```

The first command prints `idh=…` (run as step 12's `audit-verify` is, for the
same reason); grep for it. `sudo` writes every command line it runs to the
system journal, and that one holds the plain identifier and the fact that it
was looked up: on a host whose journal is read more widely than the daemon's,
look people up somewhere else, or keep the system journal as close as this
one (V4-276, F447). The same holds for the `--user` and `--handle` of steps
20 and 21. Nothing is lost by hashing:
the store's audit chain (step 12) records the real identifiers under every
setting, and the rate limiter keys in memory on the full IPv4 address, and
on the /64 of an IPv6 one.

## 16. Rate limits for phones

Phones share addresses: a carrier-grade NAT puts thousands of people behind
one IPv4 address. Every connection pays one token from its address's bucket
(`rate_per_min`, `rate_burst`), and **a login that authenticates gets its
token back**, so people logging in do not spend each other's budget — only
handshakes that fail do.

An IPv6 address is one bucket per /64. A translator that places IPv4
clients inside one IPv6 prefix (SIIT-DC, or NAT64's `64:ff9b::/96`) puts
all of them in one bucket and under one connection cap, as a carrier NAT
does: the daemon takes apart only the IPv4-mapped form, `::ffff:a.b.c.d`.
If your proxy sits behind such a translator, size `rate_per_min` and
`rate_burst` as you would for a NAT.

What it cannot fix: **one prober behind a shared address can empty it, and
everyone behind that address is refused until it refills** (spec §18). Watch
for it:

```bash
journalctl -u mldsa-authd | grep -c 'event=refused-rate-limited' || true
```

A steady trickle is probers being priced; a burst of them from one `src`
prefix during your busy hours is neighbours being locked out. Raising
`rate_burst` (say to 30) widens what one address may fail before it is
refused; `rate_global_per_sec` still bounds the daemon's total signing work.

The limiter tracks one entry per address until that address's bucket has
refilled: `60 / rate_per_min` seconds for an address that spent one token,
and k times that for one that spent k, up to `rate_burst` (since V4-320).
It needs room for what `rate_global_per_sec` can put there at once, and for
one per open connection besides (`max_slots`, since V4-315). The daemon
sizes the table from those settings at start (since V4-308) and says the
size: `info event=limiter-table count=2454` in the journal at the shipped
values, `rate_table=` in the line `mldsa-authd --check-config` prints
(`authd_admin --check-config` gives the warning below and not the figure). The most it holds is
16384; `--check-config` warns when your rates can exceed that, and past it new
addresses get a 503. A lower `rate_per_min` needs a larger table, not a
smaller one, and so does a higher `rate_burst`.

## 17. Tell people what the browser cannot do

The enrollment page says these itself; your help page should too.

- **Save the recovery codes.** The account page issues five, shown once. A
  browser may **evict** its storage — clearing site data, a private window, a
  phone short of space — and with it the only copy of the key. Recovery codes
  are the way back (spec §10.3).
- **The passphrase policy refuses the obviously weak; it does not certify
  strength.** A copied key blob can be guessed offline, and Argon2id only sets
  the price per guess.
- **Script injected into your site while a passphrase is typed takes the
  key**, usable anywhere until the device is revoked (F144). No origin-level
  bug is survivable; keep the CSP exactly as it is.
- A copied blob is an undetectable clone, and there is no hardware backing.
- **A browser trusts your TLS for the page itself** (F137). The page's code
  arrives over it on every visit, so whoever controls your certificate or your
  proxy controls what runs where the key is unlocked. The CLI does not depend
  on it. Keep the Caddyfile's HSTS header, publish a CAA record naming your
  certificate authority, and watch certificate-transparency logs for your
  name. Check that the TLS key exchange is post-quantum, because recovery
  codes cross it, shown once and typed at recovery:

  ```bash
  openssl s_client -connect authd.example.com:443 -groups X25519MLKEM768 </dev/null 2>&1 | grep "Negotiated TLS1.3 group"
  ```

  It prints `Negotiated TLS1.3 group: X25519MLKEM768` when the server offers
  it. Offered only that group, a server without it fails the handshake, and
  the line reads `<NULL>`. That needs OpenSSL 3.5 or later (checked with
  3.6.4 against hosts of both kinds). A browser shows the key exchange in its developer tools' Security
  panel.

## 18. Check it from a phone

Enroll and log in once from a real phone over mobile data, not Wi-Fi, so the
connection comes through a carrier's address. Then check the journal shows
`event=login-code-issued` with an `idh=` and a `/24`, and no plain `id=` or
full address.

**What a phone costs, measured** (V4-25; the rows are in
`bench/results.md`). Spec §14's criteria are 50 ms of login cryptography and
2 s of Argon2id. A Xiaomi 12 Pro in Chrome and Edge made a new identity
(keygen + Argon2id 3/64 MiB + sealing) in 255–393 ms, and logged in in
301–719 ms over Wi-Fi and 512–645 ms over mobile data. Edge on the development
Mac: 109 ms and 104–110 ms. Safari on the same Mac: 94 ms and 85–100 ms on a
secure origin (V4-26).

**Safari needs a secure origin** (audit F119). Safari runs a page from plain
http on any name but `localhost` without its JIT, and is then 8–30× slower:
2.1–2.3 s for each of the above. Your site is HTTPS, so its pages are a
secure context. Every iPhone browser is WebKit and none has been measured, so
try an iPhone before relying on it. A low-memory phone may still struggle with
Argon2id's 64 MiB.

To measure your own devices, on the build host (not the production daemon):

```bash
node tools/phone_timing.mjs --fixture build-release/tests/authd_wasm_fixture \
     --module-dir build-wasm/web --host <an address your phone reaches>
```

It prints a URL; open it on the phone and tap Measure. The page makes a
throwaway identity, logs in five times and reports the times back.

Each result says whether the page was a **secure context**, with the time of
a plain JavaScript loop. A phone reaches the tool over plain http, which is
not a secure context. An iPhone's WebKit may then run without its JIT, as
Safari on a Mac does, so read its row with that in mind. For a browser on the build host itself, use `--host 127.0.0.1`,
which is a secure context; `--auto` starts the page without the tap. The tool
exits 1 if no result arrived before `--minutes` ran out.

The page is served only under the name you passed as `--host`, an IP
address, or `localhost` (V4-88, F177: anything else is refused as a
DNS-rebinding page). If the phone reaches the host under another name, say
a Tailscale name for an address you passed as `--host`, add
`--host-name <that name>`.

---

# Part III — running it

What an operator does after the first day. Steps 19–23 are rehearsed like
the rest (V4-104, V4-108); each says what proves it worked.

## 19. Rotate a device key

A device replaces its own key and keeps its identity (spec §10.2). On the
laptop, through the tunnel as in step 11:

```bash
authd_client rotate --handle <handle> --key ~/.mldsa/<handle>.ek \
    --passphrase-prompt --server-id authd --server-pub ./server.pub --port 8443
authd_client login --handle <handle> --key ~/.mldsa/<handle>.ek \
    --passphrase-prompt --server-id authd --server-pub ./server.pub --port 8443
```

The login prints a code under the **new** key. The old key is now refused:
the daemon retires it when it acknowledges the rotation, so a copy of the old
`.ek` file — a backup, a stolen laptop's disk — no longer logs in.

**That is all a plain rotation ends.** A token the old key obtained stays
valid until it expires, a login code not yet exchanged still becomes a token,
and recovery codes minted while the old key worked still recover the account
onto a new device. If a copy of the old key may be in someone else's hands, rotate with
`--key-leaked` added to the command above (since V4-377; hardened in V4-384):
the daemon then ends this device's tokens and unexchanged login codes,
invalidates the user's unused recovery codes **and** pending 10-minute
`enroll_tickets`, and closes concurrent sessions on that handle. Log in again
afterwards, check `list-devices` and `audit-tail` for any device you do not
recognise, and mint new recovery codes.

`revoke-device` alone intentionally leaves existing `enroll_tickets` valid
for up to 10 minutes (F173), and revoking a user's only device ends all of
their recovery codes (locking them out until operator `recovery-issue`). For a
suspected leaked browser key (the browser page rotates without
`--key-leaked`) or a stolen device: run `disable-user` first (which spends
tokens, login codes, and `enroll_tickets` and closes sessions), inspect
`list-devices` and `audit-tail` for attacker-enrolled secondary devices,
`revoke-device` the compromised handle(s), `enable-user`, and issue a
recovery code (step 21) if the user has no remaining device (DEPLOY-02,
DEC3-13).

A rotation
interrupted between the two (the laptop sleeps, the tunnel drops) is finished
by the next `login` or `rotate`, which asks the daemon which key is live.

A `rotate` that ends with `no reply; … .ek.next is KEPT` may be run again at
once. The second run does not make another key: it says `offering the key
an earlier rotation staged … again` and offers the one in `.ek.next`,
because the first run's request may still reach the daemon (since V4-364).
If it then says `no session was opened; … is KEPT`, the first request has
probably arrived; read the line above it, which says `cannot connect` if
the daemon was not reached at all. Run `login`, which puts the new key in
place if it has. Never remove `.ek.next` to "start clean" within ten
minutes of a rotation that got no reply; it may be the only copy of the
key the daemon now accepts. After ten minutes (the daemon's
`idle_timeout_ms`, ten minutes at most) that request can no longer land:
since V4-366 the daemon refuses one that reaches it later than that after
its login, however busy it was meanwhile (`record-refused … detail=rotate-late`
in its journal). A daemon from before V4-366 does not: there, wait until it
has been restarted, which ends every session such a request could ride on.
It is removed by hand in two cases, each named
by the client:

- `was staged by an earlier rotation and cannot be opened`. If the
  passphrase was changed (`authd_admin rewrap`) since that rotation, first
  try `login` with the passphrase in use then: if the earlier request
  landed, that completes it, and the key now in `.ek` is under that older
  passphrase: rewrap it again. Otherwise wait ten minutes, check that
  `login` works with `.ek`, then remove `.ek.next` and rotate.
- `the daemon refused the key an earlier rotation staged`, said again by
  a `rotate` more than ten minutes after the rotation that got no reply,
  with a `login` in between that did not complete it. The file holds a key
  the daemon will not take, an old one put back: remove it and rotate.
  The same line follows a re-offer that reached the daemon late
  (`detail=rotate-late` in its journal). The advice holds for it as well:
  the re-offer's session began after the rotation that got no reply, so
  that rotation's request is past the daemon's window too, and the client
  asks for the ten minutes anyway. (A first rotation refused as late says
  only that the daemon refused it, and keeps `.ek.next`.)

The browser client opens its staged key after the login code has arrived,
which takes seconds on a slow device, so a browser rotation needs an
`idle_timeout_ms` well above that; the default (60 s) is. With a few seconds
or less, its `ROTATE` can be refused as late with nothing holding it.

A `.ek.next` that is a byte copy of `.ek` is removed by `rotate` itself,
which says `was a copy of the live key` (since V4-365).

Files named `<handle>.ek.next.displaced.<pid>` (or that with `.1`, `.2`, …
after it) beside a key are what the client found at `.ek.next` in place of
the key it had staged, moved aside so that the staged or accepted key could
be written (since V4-372; the client says `what was there is now …`,
`What was there is now …`, `What was at … is now …` or `it is not removed,
and is now …` when it makes one, and `could not be moved aside` when it
cannot). The client never reads
or removes them. They are whatever was put there, with the mode it had: a
file a restore or a sync tool wrote, or a key envelope. One can also be a
key the client itself staged and never sent, if that file could no longer
be read when the client came to remove it (since V4-374): the daemon never
had that key. Look at where it came
from, check that `login` works, and remove it; nothing depends on it. The
client stops moving files aside when a hundred of one process id's names
are taken, and then says the staged key `could not be put back` or `could
not be written again`, so do not let them collect. A
`<handle>.ek.next.restage.<pid>` left by a client killed in the middle of
that holds the staged key: keep it until `login` works. If `login` does not
work and `<handle>.ek.next` is not a key file, move that file away and
rename the `.restage.<pid>` file to `<handle>.ek.next`; the next `login`
asks the daemon which key is live. A later client with the same process id
does not remove such a file: it moves it to
`<handle>.ek.next.restage.<pid>.displaced.<pid>` (since V4-374), unless a
hundred of those are there already, when it writes over it without a word
(since V4-375). A `<handle>.ek.next.newpub.<pid>` file is the public half
of a key a rotate made while the directory could not be written; nothing
reads it, and it can be removed.

## 20. Lock a user out

A lost or stolen device, or someone who should no longer have access:

```bash
sudo authd_admin disable-user --socket /run/mldsa-authd/admin.sock \
     --user you --reason lost-laptop
```

Every device of that user stops logging in at once, their tokens are deleted,
and live connections are closed (spec §10.3). The reason is free text of up
to 256 bytes; `authd_admin` encodes it for the socket, so quote one that has
spaces.

## 21. Let them back in

```bash
sudo authd_admin enable-user --socket /run/mldsa-authd/admin.sock --user you
```

The user's devices log in again: enabling a user re-enables every device
they had. If a device itself was lost, **revoke it first, then enable**.
`sudo authd_admin list-devices` shows the user's handles, and
`sudo authd_admin revoke-device --socket /run/mldsa-authd/admin.sock --handle HANDLE --reason lost-laptop`
revokes one of them and leaves the others; for an operator's device it is the
only way (spec §10.3). Nothing can be enrolled or recovered for a user while
they are disabled (`user-disabled`), so the order is revoke, enable, and only
then a new device. (This section said to enrol the new device before
enabling, until V4-377; that order cannot be followed.)

**Revoking a device ends the user's unused recovery codes** (spec §10.3): a
code minted on the lost device would otherwise outlive it. A user with
another device logs in on it and mints new ones. A user whose only device is
the one revoked has no code that works and no device, and the site's sign-up
answers `user-exists`. The way back is yours to give, and it differs by what
the user's new device is.

**A browser.** A browser makes its key inside the page and has no `.pub` file
to send you, so `enroll-device` cannot be used for it. (This section said "or
the site's enrolment page" until V4-380; no page can do that.) Give the user
one recovery code instead:

```bash
sudo authd_admin recovery-issue --socket /run/mldsa-authd/admin.sock --user USER --count 1
```

The code is printed once, on standard output, and kept nowhere: pass it to the
user over a channel you trust for it, and not one that keeps a copy you would
not want kept, and clear it from your terminal scrollback (DEPLOY-18). They open the site's recovery page, enter their name and the
code, and the page enrols the browser. Issuing codes ends every code the user
had before, as minting does. The audit row is `recovery-issue`, detail
`issued-1`, under the user's name; it reads the same whether the site or you
asked for the code. Note (DEPLOY-13): **no shipped client can redeem an
operator recovery code** (use `enroll-operator` for a new operator device).

**The command-line client.** They run `authd_client keygen` and send you the
`.pub` file. A `.pub` file names its owner inside itself and nothing signs
it, so before you enrol it, check **out of band** that it is the file they
made: you both compute

```bash
tail -c 1952 HANDLE.pub | sha256sum
```

(or `shasum -a 256` on macOS) and compare the 64 digits by voice or in person. Then

```bash
sudo authd_admin enroll-device --socket /run/mldsa-authd/admin.sock \
    --user USER --handle HANDLE --pub HANDLE.pub --expect-fp THE-64-DIGITS
```

`enroll-device` prints the fingerprint of the key it is about to send, and
with `--expect-fp` it sends nothing unless the file's key has that
fingerprint (since V4-380; without the option the comparison is by eye). The
daemon's `device-enrolled` audit line carries the same value as `fp=`.
`enroll-device` is for accounts of role `user` (since V4-377); an operator's
device is `enroll-operator`. Since V4-384, `enroll-device` refuses a user with
no devices unless `--create` is passed (to catch typos that would otherwise
create an undeletable account). Inspect `list-devices` after recovery and
revoke any handle you do not recognise (DEC3-15): a lost-device holder could
have enrolled another device before revocation or redeemed a pre-existing
ticket within 10 minutes (F173).

Wrong recovery codes count toward a one-hour lock on recovery for that user,
so tell them not to try the old ones. **Issuing a new code via
`authd_admin recovery-issue` (on `admin.sock`) clears an active lockout**
atomically in the same transaction (F436, V4-394). Issuing codes over
`site.sock` still leaves any active lockout in place (F814), so a site cannot
bypass lockout by re-issuing codes.

**Whose commands these are.** The administrative socket is created mode 0600
and owned by the daemon's user, so the only accounts that can connect to it
are root and that user, whatever `admin_uids` says; `admin_uids` then decides
which of those the daemon answers. `sudo authd_admin …` (root) needs `0` in
the list. A uid in the list that is neither root nor the daemon's own cannot
use the socket at all, and `--check-config` says so (since V4-380).

Without paging flags, `list-users`, `list-devices` and `audit-tail` keep the
legacy 24-entry bound (`too-many` past 24; newest 24 for `audit-tail`; revoked
devices included). Past 24 entries, pass `--all` (or `--after <cursor>`) to
walk every page (`OK count=N more=0|1`, 24 entries per page; `--all` prints
one `OK ... END` frame per page), and pass `--active` to `list-devices`
to omit revoked devices (F872, fixed in V4-397): e.g.
`authd_admin list-users --socket /run/mldsa-authd/admin.sock --all`,
`authd_admin list-devices --socket /run/mldsa-authd/admin.sock --user ID --active --all`,
and `authd_admin audit-tail --socket /run/mldsa-authd/admin.sock --after 0 --all`.

## 22. Upgrade

An upgrade is the daemon, the browser module, the site and the proxy's
configuration together: fixes land in all four, and installing the daemon
alone leaves the others as they were first installed (V4-275, F439).

First a backup, and a copy of what is running — the binaries, the unit and
the site — so there is a way back (V4-291, F490). The copy is made only when
there is none: after an attempt that went wrong, running this block again
must not copy the new, broken binaries over the ones that worked. The last
block of this step removes the copy once the upgrade has worked.

```bash
sudo authd_admin backup --socket /run/mldsa-authd/admin.sock \
     --path /var/lib/mldsa-authd/backups/$(date +%F-%H%M)-before-upgrade.sqlite3
if sudo test -e /usr/local/lib/mldsa-authd-previous; then
    echo "/usr/local/lib/mldsa-authd-previous is still there: an earlier upgrade's copy, kept" >&2
else
    sudo install -d -o root -g root -m 0755 /usr/local/lib/mldsa-authd-previous
    sudo cp -p /usr/local/bin/mldsa-authd /usr/local/bin/authd_admin /usr/local/bin/authd_client \
         /etc/systemd/system/mldsa-authd.service \
         /etc/systemd/system/mldsa-authd-audit.service \
         /etc/systemd/system/mldsa-authd-audit.timer \
         /etc/mldsa-authd/authd.conf \
         /etc/caddy/Caddyfile \
         /usr/local/lib/mldsa-authd-previous/
    sudo cp -a /opt/mldsa-site /usr/local/lib/mldsa-authd-previous/site
fi
```

Then the daemon. Build the new source as in step 1, check it as in step 2,
install it as in step 3, and restart:

```bash
cd /opt/build/mldsa-auth
git pull --ff-only
cmake --build build-release -j"$(nproc)"
tools/audit/check_hardening.sh build-release --require
tools/check_backend_symbols.sh build-release   # add --expect c for x86_64 generic builds
sudo cmake --install build-release --prefix /usr/local --component mldsa-authd
sudo diff -u /etc/systemd/system/mldsa-authd.service \
     /usr/local/share/mldsa-authd/mldsa-authd.service && echo "the unit is unchanged"
for u in mldsa-authd-audit.service mldsa-authd-audit.timer; do
    sudo diff -u /etc/systemd/system/$u /usr/local/share/mldsa-authd/$u && echo "$u is unchanged"
done
# The restart is made only if the check passes, or the service is down
# and there is nothing to check against (see below).
if systemctl is-active --quiet mldsa-authd \
   && ! sudo authd_admin --check-config --config /etc/mldsa-authd/authd.conf; then
    echo "the check of this configuration by the new build did not pass: NOT restarted"; false
else
    sudo systemctl restart mldsa-authd
fi
journalctl -u mldsa-authd -n 5 --no-pager
```

The store, the key and the configuration are untouched by an install. The
install refreshes the example unit in `/usr/local/share/mldsa-authd/` but not
the copy in `/etc/systemd/system/`: if the `diff` shows a change, read it, copy
the new unit over (keeping your own `LimitMEMLOCK`, step 8), and run
`sudo systemctl daemon-reload` before the restart. `restart` returns when the
new daemon is listening (`Type=notify`, V4-104: as `Type=simple` it returned at
fork, and a login sent straight after found nothing listening). The journal
should show `event=started` again, and an existing device logs in as before.

The `--check-config` line is the new build's, run while the old daemon is
still serving: if it refuses your configuration (exit 3), the restart is
not made and the block says so; read what the check printed first (a
`sudo` that could not run ends the same way, with its own message above).
The new build is installed by then: the service goes on running the old
one, and the next start, whenever it comes, will be the new build's. Mend
the configuration, or put the old build back (below), before that. It checks
less than the start does, as root and without the passphrase. It
is run only while the service is active: the passphrase is a credential
systemd holds for a running unit (step 6), and with the service down the
check would report that file missing from a configuration that is right.

Note: verify the pulled commit passed CI and nightly before building. On a
production host where downtime matters, you can also run
`sudo build-release/apps/authd/authd_admin --check-config --config /etc/mldsa-authd/authd.conf`
while `mldsa-authd` is active (before overwriting `/usr/local/bin/*`; as root
it checks syntax and paths only, not credential ownership or contents). If a
rollback crosses a SQLite `schema_version` increase, stop `mldsa-authd`, remove
any stale `/var/lib/mldsa-authd/store.sqlite3-wal` and
`/var/lib/mldsa-authd/store.sqlite3-shm`, and restore the
`-before-upgrade.sqlite3` backup from the start of this step alongside the
previous binaries, units, `authd.conf`, and `Caddyfile`.

If it does not start, the unit's `ExecStartPre` has run the new build's
`--check-config` on your configuration, and the journal names what it
refused: a newer build can be stricter about a file an older one accepted.
Fix the file, or go back to what was running. The daemon is stopped first:
a running binary cannot be copied over (`Text file busy`), and a `restart`
after a copy that failed restarted the new build. The unit goes back with
the binaries, since an old binary under a newer unit may not do what that
unit asks of it (its watchdog, say):

```text
sudo systemctl stop mldsa-authd
P=/usr/local/lib/mldsa-authd-previous
for b in mldsa-authd authd_admin authd_client; do sudo install -m 0755 "$P/$b" /usr/local/bin/$b; done
sudo install -m 0644 "$P/mldsa-authd.service" /etc/systemd/system/mldsa-authd.service
sudo install -m 0644 "$P/mldsa-authd-audit.service" /etc/systemd/system/mldsa-authd-audit.service
sudo install -m 0644 "$P/mldsa-authd-audit.timer" /etc/systemd/system/mldsa-authd-audit.timer
sudo install -o mldsa-authd -g mldsa-authd -m 0600 "$P/authd.conf" /etc/mldsa-authd/authd.conf
sudo install -m 0644 "$P/Caddyfile" /etc/caddy/Caddyfile
sudo systemctl daemon-reload
sudo systemctl reset-failed mldsa-authd
sudo systemctl restart caddy
sudo systemctl start mldsa-authd
```

And the site, if the new one will not start (it refuses a command line it
does not know, F457): `sudo rm -rf /opt/mldsa-site && sudo cp -a
/usr/local/lib/mldsa-authd-previous/site /opt/mldsa-site`, then restart it.

Then the browser module, the pages and the site, which step 14 copied and
nothing since has replaced:

```bash
cd /opt/build/mldsa-auth
cmake --build build-wasm -j"$(nproc)"
ctest --test-dir build-wasm
sudo rm -rf /opt/mldsa-site/web /opt/mldsa-site/examples/site-node
sudo cp -r web /opt/mldsa-site/web
sudo cp -r examples/site-node /opt/mldsa-site/examples/site-node
sudo cp build-wasm/web/mldsa_client.mjs build-wasm/web/mldsa_client.wasm /opt/mldsa-site/module/
sudo diff -u /etc/caddy/Caddyfile /usr/local/share/mldsa-authd/Caddyfile.example \
     || echo "the Caddyfile differs from the example: read the diff"
```

`ctest` must report all 3 passed, as in step 13. Restart the site under your
process manager. **Every visitor is logged out when the site restarts**: its
sessions are in its memory, not the daemon's store. A visitor in the middle
of a recovery starts it again, with another recovery code. The `diff`
against the example Caddyfile always shows your hostname; read the rest, and
if the example has changed, apply the change and `sudo systemctl restart caddy`
(required because `admin off` disables live reload). If your build host used a
restrictive umask, ensure `/opt/mldsa-site/web` and
`/opt/mldsa-site/examples/site-node` are `0755` for directories and `0644` for
files.

When an existing device has logged in, a browser has logged in through the
site and the journal shows nothing new at ERROR, the upgrade has worked:
remove the copy, so that the next upgrade makes its own.

```bash
sudo rm -rf /usr/local/lib/mldsa-authd-previous
```

## 23. Change the server passphrase

`authd_admin rewrap` re-seals `server.ek` under a new passphrase. The store's
audit chain and the journal's pseudonyms are keyed from a **store root key**
sealed inside `server.ek` (spec §12, version 2 of the format, V4-108), and
`rewrap` carries that key over: after the change `audit-verify` still verifies
every entry, and a user's `idh=` is the one it was. Before V4-108 those keys
came from the passphrase itself, and a change broke both (audit finding F190).

A new passphrase the service user alone can read, and the key re-sealed under
it — into a **new file**; `server.ek` is not touched:

```bash
sudo -u mldsa-authd sh -c 'umask 077; openssl rand -base64 33 | tr -d "\n" \
     > /var/lib/mldsa-authd/pass.new'
sudo systemd-run --quiet --wait --pipe --collect -p User=mldsa-authd \
     -p LoadCredentialEncrypted=passphrase:/etc/mldsa-authd/passphrase.cred \
     sh -c 'exec authd_admin rewrap --id authd \
     --in /var/lib/mldsa-authd/server.ek \
     --out /var/lib/mldsa-authd/server.ek.new \
     --old-passphrase-file "$CREDENTIALS_DIRECTORY/passphrase" \
     --new-passphrase-file /var/lib/mldsa-authd/pass.new'
```

It prints that it wrote `server.ek.new` (`MLDSAEK1 version 2, mode 0600`) and
that the chain and the pseudonyms carry over. **Copy the new passphrase
offline now**, exactly as in step 6 (`sudo base64 /var/lib/mldsa-authd/pass.new`,
and keep the line it prints): there is still no escrow. This file already
looks like base64; encode it all the same, so that what you keep is always
undone the same way, by one `base64 -d`.

The new credential, beside the old one, and proof that the new pair opens the
store **before** anything is swapped:

```bash
sudo systemd-creds encrypt --name=passphrase \
     /var/lib/mldsa-authd/pass.new /etc/mldsa-authd/passphrase.cred.new
sudo chmod 0600 /etc/mldsa-authd/passphrase.cred.new
sudo systemd-run --quiet --wait --pipe --collect -p User=mldsa-authd \
     -p LoadCredentialEncrypted=passphrase:/etc/mldsa-authd/passphrase.cred.new \
     sh -c 'exec authd_admin audit-verify \
     --store /var/lib/mldsa-authd/store.sqlite3 \
     --key /var/lib/mldsa-authd/server.ek.new \
     --passphrase-file "$CREDENTIALS_DIRECTORY/passphrase" \
     --server-id authd'
```

It must say `the audit chain verifies`. If it does not, stop: nothing has
changed yet, and the daemon is still running on the old key and credential.

Swap both, keeping the old pair until the new one has served a login:

```bash
sudo systemctl stop mldsa-authd
sudo mv /var/lib/mldsa-authd/server.ek /var/lib/mldsa-authd/server.ek.old
sudo mv /var/lib/mldsa-authd/server.ek.new /var/lib/mldsa-authd/server.ek
sudo mv /etc/mldsa-authd/passphrase.cred /etc/mldsa-authd/passphrase.cred.old
sudo mv /etc/mldsa-authd/passphrase.cred.new /etc/mldsa-authd/passphrase.cred
sudo systemctl start mldsa-authd
journalctl -u mldsa-authd -n 5 --no-pager
```

The journal shows `event=started`. Log in as in step 11, and run step 12's
`audit-verify` once more: it reads the swapped files now. To go back instead,
stop the daemon and move the two `.old` files back. Once a login has worked:

```bash
sudo shred -u /var/lib/mldsa-authd/pass.new /var/lib/mldsa-authd/server.ek.old \
     /etc/mldsa-authd/passphrase.cred.old
```

Three things this does not do:

- **It does not revoke a copy.** A copy of the old `server.ek` — in a backup,
  on a stolen disk — still opens under the old passphrase, and it holds the
  same server key. Changing the passphrase protects a key file nobody has
  copied; if the file and its passphrase both leaked, the server's identity
  has, and that needs a new server key, which this runbook does not cover.
  Replace your own backups of `server.ek` with the new file.
- **It does not change `server.pub`.** Clients pin the same key as before.
- **It is one-way for the binary.** The file `rewrap` writes is version 2, and
  a daemon older than V4-108 refuses it (`bad-format`). Keep `server.ek.old`
  and its credential until you are sure you will not go back to an older
  build. A key file made before V4-108 (version 1) needs nothing done to it:
  the daemon reads both, and its store keeps verifying; the first `rewrap`
  makes it version 2 with the same keys.

## 24. Restore onto a new host

When the host is gone and what you have is the directory from step 12
("What to keep off this host") and the passphrase.

On the new host, do steps 1–4 as written. **Do not run step 5**: `init`
would make a new server identity, and the point is to keep the old one. Copy
the directory back to `/root/mldsa-authd-offhost`. Write the passphrase you
kept into `/var/lib/mldsa-authd/pass` (mode 0600, owned by `mldsa-authd`):
from the line step 6 printed (or step 23, if the passphrase was changed
since), `base64 -d` gives back the file, byte for byte. Do not put the line
on a command line, where the shell's history keeps it: run
`sudo -u mldsa-authd sh -c 'umask 077; base64 -d > /var/lib/mldsa-authd/pass'`,
paste the line, press Enter and then Ctrl-D. Then run
step 6's last block, which encrypts it for *this* host and shreds the file.
Install your `authd.conf` from the directory instead of the example in step
7, and **check its `site_uids` and `proxy_uids` against this host**
(`id -u www-data`, `id -u caddy`): the file carries the old host's numbers,
and a package's user need not get the same one here. Do step 8. Then put the
key and the store in place, and enable the service as step 9 did, so that it
also starts at the next boot:

```bash
OFFHOST=/root/mldsa-authd-offhost                 # the copies, back on this host
BACKUP=$OFFHOST/YYYY-MM-DD.sqlite3                # the store backup to restore
sudo install -o mldsa-authd -g mldsa-authd -m 0600 $OFFHOST/server.ek /var/lib/mldsa-authd/server.ek
sudo install -o mldsa-authd -g mldsa-authd -m 0644 $OFFHOST/server.pub /var/lib/mldsa-authd/server.pub
sudo install -o mldsa-authd -g mldsa-authd -m 0600 "$BACKUP" /var/lib/mldsa-authd/store.sqlite3
sudo systemctl enable --now mldsa-authd
systemctl is-active mldsa-authd
systemctl is-enabled mldsa-authd
```

`active`, and `enabled`: a restored daemon that is only started is down again
after the first reboot. Run `audit-verify` (step 12) and compare the head MAC
with the one you recorded off the host for that backup. Then **step 12's audit
timer** (its block that copies the two `mldsa-authd-audit` units and enables
the timer): the hourly check is this host's to install again, as are the
backups. Then steps 10 and, for the site, 13–14.
Clients need nothing: the server key is the one they pinned.

What comes back is the store **as of that backup**:

- A device enrolled after it is not there. Enrol it again (step 11).
- A device that **rotated its key** after it (step 19) cannot log in: the
  store holds the old public key and the device holds only the new secret.
  Its login fails at `login-code`, and enrolling its current `.pub` under the
  same handle is refused (`exists-different-key`). **If it rotated because its
  key leaked, revoke the old handle first** (the restore re-activates the
  leaked key and the device no longer holds it to rotate again). Make that
  device a new key with `authd_client keygen` and enrol it as in step 11 (for
  an operator) or with `authd_admin enroll-device` from step 21 (for a user).
- Sessions and recovery codes are as they were at the backup.
- **So is every revocation.** A device revoked, a user disabled, or a key
  rotated away from after the backup is as it was before: revoke and disable
  again (steps 20 and 21), and re-enrol any device that rotated away from a
  compromised key, before anything else. Step 12's
  "Restoring" says how to list them.

If the daemon does not start and says `audit-chain-corrupt`, the `server.ek`
is not the one this store was made with ("When it will not start", below).

**How this step is rehearsed.** CI has one host, so it cannot lose it. The
rehearsal takes a fresh backup and a fresh copy with step 12's commands,
stops the daemon, deletes `server.ek`, `server.pub` and the store, and runs
the block above; then the operator's device logs in with its unchanged pin
and `audit-verify` verifies. The credential is not re-created there: on the
same host the old one still opens, and step 6 is rehearsed in its own place.

---

## When it will not start

The daemon's exit code says which half is wrong (spec §13):

| Exit | Meaning | Look at |
|---|---|---|
| 3 | configuration | the message names the setting and its line — or, for a setting that is missing or two sockets given one path, the setting itself (`missing-required-key: site_uids (site_socket is set)`, `socket-paths-collide: site_socket and admin_socket`; since V4-160) — or the file the configuration names that cannot be used: the server key or its passphrase file, missing, with unsafe modes, malformed, or not opened by the passphrase (since V4-61, F126) — check the credential and the file modes; `--check-config` reports configuration lines without starting |
| 1 | operation failed | the store would not open, or an internal failure |
| 2 | usage | the unit's `ExecStart` |

Common ones, and what they actually are:

- **`passphrase file …: unsafe-permissions`** (before V4-61:
  `permissions (mode must be 0600)`) — a passphrase file must be a regular
  file, mode 0600 or tighter, owned by the service user. The one exception is
  systemd's own credential: a `LoadCredentialEncrypted` credential arrives
  root:root, mode 0440, read through an ACL, and the daemon accepts that shape
  only directly inside `$CREDENTIALS_DIRECTORY` (spec §12, erratum 74). A file
  you copied by hand is held to the first rule and may not meet it.
- **`unix listener …: path`** — the socket path cannot be used: longer than
  `sun_path` (104–108 bytes), something that is not a socket is already
  there, or a stale socket that cannot be removed.
  `--check-config` refuses the first two before the daemon tries to bind.
- **`unix listener …: mode`** (also `site socket` and `admin socket`; since
  V4-344) — the socket was made with a mode other than the one the daemon
  asks for (0660, or 0600 for the admin socket). The daemon makes it with
  the right mode in one step and does not change it afterwards, so
  something else narrowed it: in practice a default ACL on the socket's
  directory (`getfacl` shows `default:` lines). Remove the default ACL
  (`setfacl -k <directory>`). The unit's own runtime directory has none.
- **`loopback listener: in-use`** (`bind` before V4-362) — another program,
  or a second daemon, holds `listen_port` (8443 in the example) on 127.0.0.1
  (F448). `loopback listener: bind` is now any other failure to bind the
  port: in practice a port below 1024 without the capability for it.
- **`this start created the store, and another daemon is listening …; it is left in place`** —
  follows an `in-use` line (the two entries around this one), from a start
  that had found no store and made one. The usual cause is two daemons
  started on one configuration: the store is then the running daemon's, and
  this start has exited 1 and removed nothing. If what holds the socket or
  the port is NOT a daemon of this configuration (another program on
  `listen_port`, another configuration that shares a socket path), nothing
  is using the store: it is empty, it stays where it is, and the next start
  takes it without saying that a store was created. Check `store_path`
  before that start if this was the first start of a deployment.
- **`unix listener …: in-use`** (also `site socket` and `admin socket`) —
  something is listening on that socket: the service is already running, or a
  second unit or a hand-started daemon uses the same configuration. The
  running daemon is not disturbed. A socket left behind by a killed daemon
  does not cause this; it is replaced.
- **`…/store.sqlite3: audit-chain-corrupt: the last audit entry was not
  written under this server key`** (exit 1, since V4-151) — the store and
  `server.ek` do not belong together. The usual cause is a store backup
  restored beside a newly made key, or `key_path` naming the wrong file: put
  the `server.ek` that store was made with in place. If the key is the right
  one, the end of the store was altered: treat it as an incident and restore
  a backup (step 12). The daemon does not start in either case, because
  every entry it appended would be under a key the chain does not verify
  with.
- **`…/store.sqlite3: store-corrupt`**, followed by **`the file is not
  shaped as this build makes a store; the first difference: …`** (exit 1,
  since V4-341) — the file holds a table, index, trigger or view this
  build does not make, or lacks one it does, or one of them is defined
  differently. The line says which, of the first: `it lacks index
  one_active_key`, `it has table …, which this build does not make`, `it
  has …, defined otherwise than this build defines it`. No table, index or
  row of the file was changed by the attempt. If you did not do it (a tool that added an index, a
  schema edited by hand), treat it as an incident: someone who can write
  the file has, so restore a backup (step 12) and find out how. Running
  `ANALYZE`, `PRAGMA optimize` or `VACUUM` on the store does not cause
  this. A file made by a newer build says `unsupported-schema-version`
  instead, from the daemon and from `authd_admin`. One other cause is not
  an incident: a build before V4-341 that was killed during its very first
  start, while it was still making the tables, leaves a file with some of
  them, which is refused from then on (`it lacks …`). It never held
  anything: delete it and start again.
- **`…/store.sqlite3: store-corrupt`**, followed by **`… the first
  difference: it holds rows and lacks its store_id, its decoy key or its
  schema version`** (since V4-344) — the file has a store's tables, with
  users, devices or audit entries in them, but one of the three values
  every store is given when it is made is gone. The daemon will not give
  it a new one: the audit chain is keyed from the store's id. Nothing
  removes those values in normal running, so treat it as an incident and
  restore a backup (step 12).
- **`…/store.sqlite3: io`** followed by **`store_path is a symbolic link;
  name the file itself`** (since V4-345) — the daemon does not open its
  store through a link: it could not keep the store's mode, or remove it
  after a failed first start. Put the target's own path in `store_path`. A
  directory on the way may be a link.
- **`…/store.sqlite3: io`** followed by a line that says why the store
  cannot be written (since V4-345; three lines since V4-347). The daemon
  used to start on such a store and fail every request.
  - **`the store cannot be written by this user (its mode or its owner)`**
    — `chown` it to the service user, mode 0600 (step 4).
  - **`the store is on a read-only file system`** — under the shipped unit
    everything but the state directory is read-only to the daemon
    (`ProtectSystem=strict`). Keep `store_path` under
    `/var/lib/mldsa-authd`, or add its directory to `ReadWritePaths=`.
  - **`the file is marked immutable or append-only`** — `lsattr` shows it
    (`chattr -i`, `chattr -a`).
  - **`there is no store, and …`** (since V4-348) — the first start, and
    the directory `store_path` is in cannot be written: it is on a
    read-only file system (the same remedy as above), or the service user
    cannot write it.
  - **`the store's directory cannot be searched by this user, so whether a
    store is there cannot be seen`** (since V4-349) — the service user
    lacks the `x` bit on the directory. A store may be in it: one restored
    as root into a root-only directory is the usual way to get here.
- **`warn event=accept-failed`** in the journal of a running daemon — an
  `accept()` failed, which in practice means the process is out of open
  files. A daemon that knows its limit is short holds fewer connections so
  that this does not happen (step 9, `warn event=fd-limit`), so seeing it
  means the limit was reached some other way; the system-wide one is the
  first to check. Logged once per run of failures on
  a listener, not once per connection; the daemon retries every 100 ms and
  recovers by itself when connections close. While it lasts, `authd_admin`
  cannot connect either.
- **`error event=loop-failed`**, with only the `stopped` lines after it — `poll()`
  failed, which in practice means the kernel had no memory for it. The
  daemon exits 1 and systemd starts it again after `RestartSec`; sessions
  that were open are gone and their users log in again. If it recurs, look
  at the host's memory before the daemon.
- **`Watchdog timeout (limit 30s)!` from systemd, then a restart** — the
  daemon's loop stopped turning for thirty seconds: it is the loop that
  tells systemd it is alive, once a second. systemd killed it (`SIGKILL`,
  so no drain and no `stopped` lines) and started it again; sessions that
  were open are gone. The daemon logs nothing about it, because a hung
  daemon cannot. A machine suspended or a process stopped with `SIGSTOP`
  for that long reads the same way. If it recurs with neither, the journal
  lines just before it are the report to send.
- **`its directory does not exist`** — the daemon creates sockets and the
  store, never directories. Step 4 is the one that was skipped.
- **`authd.conf: io (Permission denied)`** — the daemon cannot read its
  configuration (the parenthesis names the cause since V4-101): it runs
  as `mldsa-authd`, so the file must be that user's and `/etc/mldsa-authd`
  must admit its group (steps 4 and 7).
- **Everything starts, no client can connect** — check `proxy_protocol` in
  the `--check-config` line at the top of the journal and the proxy's uid in
  `proxy_uids`. In the journal: `warn event=listener-peer-rejected uid=N
  detail=proxy` (or `site`, `admin`; since V4-306) for a peer whose uid is not
  in that socket's list — compare N with the list `detail` names; `warn event=closed-protocol
  detail=protocol` for a proxy that sends no PROXY v2 preamble;
  `refused-no-client-address` for one whose preamble names no client.
- **`decryption-failed`** opening the server key or a device key — the
  passphrase is not the one the file was sealed with. **`id-mismatch`** (since
  V4-276; before it `decrypted-image-invalid`) — the passphrase opened the
  file and it is another identity's key: `server_id`, `--server-id` or
  `--handle` names another (F443). Neither means the file is damaged.
- **`audit-verify` … `FAILED at entry 1`, on every backup** — `--key` is not
  the server key the stores were written with, more likely than every backup
  being altered (F446).
- **`the daemon could not record the login`** from `authd_client`, or
  `daemon-could-not-answer` on the login page (since V4-312, F431) — the
  daemon accepted the device's key and its store then failed: the journal has
  `error event=store-read-failed` or `error event=login-code-failed` at that
  moment. Nothing is wrong with the key and nothing was changed on the
  device; mend the store (a full disk, a damaged file) and log in again.
  `authd_client` exits 1 for this, and 3 for a `--key` it cannot open.
- **`Unexpected NULL returned from … API. Exiting.`**, and the daemon gone
  with exit 1 (F435) — an allocation inside liboqs's SHA-3 failed and the
  library exits the process; this daemon cannot catch it. It needs a host that
  refuses memory (`vm.overcommit_memory = 2`, or a `LimitAS=` added to the
  unit): give the daemon more memory or lower `max_slots`. systemd starts it
  again; connections in flight at that moment are lost.
- **Journal lines and operational checks worth an alert** (F449, DEPLOY-10):
  wire `OnFailure=` on `mldsa-authd.service` and `mldsa-authd-audit.service`
  to your notifier, and alert on `NRestarts > 0`, `mldsa-authd-audit.service`
  exit 1/3, `event=store-created`, `warn event=memlock-limit`,
  `warn event=fd-limit`, `event=accept-failed`, `event=refused-rate-limited`,
  `event=accept-refused-no-slot`, `error event=local-internal` (a local request
  the daemon failed to serve: a full disk, a locked store; a refused BACKUP
  also writes one), `error event=store-read-failed` (enrolled devices are
  refused as if unknown while it lasts), `server-hello-failed
  detail=ledger-full` (raise `max_slots` or lower `handshake_timeout_ms`),
  `enroll-key-mismatch`, `enroll-recovery`, and `enroll-without-continuity`,
  plus disk free space, backup age (> 36 h), and Certificate Transparency logs
  for your domain.

### CLI failures & fault codes

Since V4-401 (F451), `mldsa-authd`, `authd_admin`, and `authd_client` append a
canonical `[fault=<code>]` suffix beside their existing status words so scripts
and operators see the same fault token across all three tools:

| Fault token | Existing tool words | Meaning and action |
|---|---|---|
| `[fault=missing-file]` | `cannot-open`, `io` (`ENOENT`) | Key or passphrase file does not exist; check the path |
| `[fault=not-owned]` | `not-owned-by-this-user` | Passphrase file is owned by another uid; fix ownership or use `LoadCredentialEncrypted=` |
| `[fault=unsafe-permissions]` | `unsafe-permissions` | Key or passphrase file has group/other bits set (or key is owned by another uid); run `chmod 0600` (or fix owner) |
| `[fault=cannot-connect]` | `cannot-connect`, `cannot connect` | Socket missing, permission denied, or nothing listening; check `systemctl is-active mldsa-authd`, user, and `--socket`/`--port` |
| `[fault=closed-before-server-hello]` | `failed at server-hello` | TCP/WebSocket connection closed before ServerHello; usually a stopped daemon or a dead SSH tunnel target (step 11) |
| `[fault=decryption-failed]` | `decryption-failed` | Wrong passphrase for the sealed key envelope |
| `[fault=bad-format]` | `bad-format`, `bad-kdf-params`, `decrypted-image-invalid` | Envelope header, KDF bounds, or decrypted image is malformed |
| `[fault=id-mismatch]` | `id-mismatch` | Passphrase opened the envelope, but its embedded identity does not match `server_id`, `--server-id`, or `--handle` |

## What this deployment does not do

- No HSM or TPM key custody: root on this host can read the server key from
  memory. `systemd-creds` protects it at rest, not at runtime.
- One host. No replication, no failover; the store is a single SQLite file.
- The head MAC is journaled hourly by the audit timer (step 12), not sent
  anywhere: getting it off this host is your log shipping's job (spec §18).
- Server identity-key rotation is not specified: changing it means
  redistributing `server.pub` to every client. Browsers pin the key at
  enrollment and refuse another (F137), so every browser identity must be
  enrolled again.
- It does not protect browser users from whoever controls the site's TLS
  (F137, §17 above).
