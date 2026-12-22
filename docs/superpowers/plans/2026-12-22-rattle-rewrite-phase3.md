# ntx → Rattle, Phase 3 (IO shell + session) Implementation Plan
**For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans implement plan task-by-task. Steps use checkbox (`- [ ]`) syntax tracking.
**Goal:** Ship the working client: thin `[U]` shells over `std::os::linux` (sockets, epoll pump, store, files) wrapped around the proved codecs, the proved session transition function `(state, event) → (state, [action])`, share/CLI/IPC, and `ntx_bin` — until a real torrent downloads and seeds with the same flags as the C binary.
**Architecture:** Split exactly where the C state machine meets the socket: everything decision-shaped (piece/block maths already from phase 1, DHT routing from phase 1, tracker URL/announce scheduling, peer selection, choke algorithm, share hashing plan) becomes total/proved Rattle over plain data; syscalls live only in `#[unconfined]` shells using `std::os::linux` bindings (289 bound; `epoll_*`, `socket`, `setsockopt`, `sendto`/`recvfrom`, `pread`/`pwrite`, `openat`, `clock_gettime` all present — no `asm fn`, no FFI, no forking). Each `[U]` shell keeps contract-free boundaries but its data-flow partner function carries the contract; KAT/golden fixtures validate wire bytes end-to-end.
**Tech Stack:** Rattle + AnTT, Bazel 9.3.1 under FEX, `std::os::linux` syscall bindings, phase-1/2 crates. Oracles: `test/interop/` scripts, `test/t_session*.c`, `test/t_dht*.c`, `test/t_tracker*`, golden torrents under `test/fixtures/`, live trackers on the box.
**Spec:** `docs/superpowers/specs/2026-12-20-rattle-rewrite-design.md` (§Crates rows phase 3, §Phasing 3)
## Global Constraints
Inherited verbatim from `docs/superpowers/plans/2026-12-20-rattle-rewrite-phase1.md` and `…-phase2.md` §Global Constraints — read both before starting. Additional for phase 3:
- `#[unconfined]` appears only in: `ntx_sys`, `ntx_store`'s fd ops, `ntx_sock`, `ntx_netx`, socket halves of dht/trackers/doh/https/pcp/proxy, pump + `main` in `ntx_bin`. Nothing else. Reviewer greps `unconfined` per crate and rejects drift.
- Never wrap a syscall directly in a shell; go through `ntx_sys`'s one-line wrappers so the io-log spec boundary stays in one crate.
- No thread. C is single-threaded epoll; Rattle keeps one pump. No `spawn`, no shared state.
- Time comes only from `ntx_sys::now_ms()` (`clock_gettime MONOTONIC`); functions taking time take it as a parameter (`now_ms: u64`) so they stay provable/pure.
- Any panic path (unwrap on fd, index) in a `[U]` crate requires the error to be handled into an action/log line; `main` never aborts without a printed reason — parity with C's exit codes (`src/ntx_main.c` table).
- Every networked `[U]` shell's wire bytes must equal C's for the same fixture input (differential via `gen_vectors.py difftest`, Task 15).

## Review Focus
1. **fd leak on error path** — every `socket`/`openat`/`accept` in shells pairs with `close` on every branch including epoll-add failure; parity harness watches `/proc/self/fd` count.
2. **Partial write / short read** — non-blocking `send`/`recv` return counts; pump must queue and retry exactly like C (`ntx_netx.c`), dropping only on peer close/timeout. Golden transcript replays catch lost bytes.
3. **Event-loop starvation** — one misbehaving peer cannot monopolize pump: per-iteration callback budget mirrors C's; tested with 8 flooding fake peers.
4. **Store offset math at part boundaries** — multi-part (`open_parts`) resume: write at part edge, read past EOF returns zeros per C, `complete` gate prevents serving unverified piece.
5. **Announce interval / lease timers** — tracker `interval` clamp, PCP lifetime renewal at ½, rebind after epoch change (C `t_portmap` flake class): timers are pure functions of `now_ms` + state here, so table-test them proved.
6. **DHT spoofed responses** — token check, wrong transaction id, self-address in `nodes` must not poison routing table; routing mutations proved in phase 1, the accept/reject filter is proved here.
7. **CLI arg abuse** — unknown flags, `--share` of missing path, `--proxy` malformed spec: C prints usage/exits nonzero (`test/cli_errors.sh`); Rattle matches strings and codes.

---
### Task 1: `ntx_sys` — syscall thin layer
**Files:** Create `rattle/crates/ntx_sys/{BUILD.bazel,src/lib.rt}` (+ `src/tests.rt` none — io)
**Interfaces:**
- Consumes: `std::os::linux`.
- Produces (`#[unconfined]` one-liners, `Errno` in, `Option`/`Result` out):
- `pub fn now_ms() -> u64`, `pub fn nanosleep_us(us: u64)`
- socket ops: `socket_domain(t: SockDomain) -> Option<i32>`, `set_reuseaddr/set_v6only/set_timeouts(fd, sec)`, `bind4/bind6/connect4/connect6/listen/accept/sendto/recvfrom/send/recv`, `ioctl_fionbio(fd, on)`
- file ops: `openat_ro(path)`, `openat_rw_create(path)`, `pread(fd, off, n) -> Option<Vec<u8>>`, `pwrite(fd, off, bytes) -> Option<usize>`, `ftruncate`, `close`, `rename`, `unlink`, `getrandom(buf)`
- epoll: `epoll_new() -> Option<i32>`, `epoll_add/mod/del(ep, fd, ev) -> bool`, `epoll_wait(ep, timeout_ms) -> Vec<(i32, Ev)>`
- [ ] **Step 1: wrappers** mirroring the list; each is 1–3 lines over `std::os::linux`; translate `-errno` into `None`/`Err(Eagain|Eintr|Other)`.
- [ ] **Step 2: `EINTR` retry policy** decided here: retry in `ntx_sys` for `pread/pwrite/epoll_wait/accept`, expose `EAGAIN` for net ops (pump handles). Document on each fn.
- [ ] **Step 3: smoke bin** `crates/sys_smoke` (unproved o3) opens socket, binds :0, epoll-adds, closes; prints `ok`. `make -C rattle dev CRATE=sys_smoke`-style run.
- [ ] **Step 4: Commit** `feat(rattle): thin unconfined syscall layer over std::os::linux`

### Task 2: `ntx_store` — file layout + resume
**Files:** Create `rattle/crates/ntx_store/` (+ `src/tests.rt` on model)
**Interfaces:**
- Consumes: `ntx_sys`, `ntx_sha256` (verify helpers), phase-1 `ntx_piece`.
- Produces:
- pure model (P): `pub struct Layout { size: u64, parts: Vec<Part> }`; `#[total] pub fn span(l: &Layout, i: u32, off: u32, len: u32) -> Option<(u32 /*part*/, u64 /*off*/)>`; `#[total] pub fn complete_ok(l: &Layout, verified: &[bool], i: u32) -> bool`; `pmap` bitmap get/set pure fns
- shell (U): `open(path, size, ps)`, `open_parts(specs...)`, `read(i, off, len)`, `write(i, off, bytes)`, `close` via `ntx_sys`
- specs: `specs.span_of` (bijection piece-offset ↔ file-offset per C `ntx_store.c`), `specs.no_overlap`.
- [ ] **Step 1: specs + contracts** on `span` incl. past-EOF ⇒ `None`, zero-length span ok; `complete_ok` ensures serving only verified pieces.
- [ ] **Step 2: model tests** — table: single part, 3 uneven parts, `ps` not divisor, i past end, overflow near `u32::MAX*ps`.
- [ ] **Step 3: shell** over `ntx_sys::pwrite/pread`; resume = reopen same path + size + parts ⇒ identical `span` (tested by golden fixture re-open).
- [ ] **Step 4: differential** — C `t_store*.c` cases re-expressed as model tests (extract via `gen_vectors.py store` mode added here).
- [ ] **Step 5: sabotage** — span ignores part offset; pmap bit index LSB-first. Fail required.
- [ ] **Step 6: Commit** `feat(rattle): proved store layout with unconfined file shell`

### Task 3: `ntx_sock` + `ntx_netx` pump
**Files:** Create `rattle/crates/ntx_sock/`, `rattle/crates/ntx_netx/`
**Interfaces:**
- Consumes: `ntx_sys`.
- Produces (U shells):
- `ntx_sock::{tcp4, tcp6, udp4, udp6, bind0, bind_range, bind6, bind_range6, listen, accept4, connect4(fd, ip_net, port), connect_addr, set_timeouts}` mirroring `ntx_sock.h`
- `ntx_netx`: `pub struct Netx { ... }`, `new()`, `add(fd, ev, token)`, `del(fd)`, `mod_ev(fd, ev)`, `run_once(timeout_ms) -> Vec<Event>` where `Event = { token, kind: Readable|Writable|Error|Hup }`, `quit()`
- specs (pure callback budget fn): `#[total] pub fn schedule(pending: &[(u32, Ev)], budget: usize) -> Vec<(u32, Ev)>` — deterministic order + cap (Review Focus 3), proved.
- [ ] **Step 1: implement pump** over `epoll_*`; loop invariant on fd set.
- [ ] **Step 2: `schedule` proof + tests** — budget 0/n/exhausted, duplicate tokens, error-before-hup precedence per C.
- [ ] **Step 3: fd leak test** — dev bin: open 200 sockets through pump, kill half, assert live fd count (Review Focus 1).
- [ ] **Step 4: sabotage** — `mod_ev` ignores write flag; schedule drops errors. Fail.
- [ ] **Step 5: Commit** `feat(rattle): socket helpers and epoll pump`

### Task 4: `ntx_doh` + `ntx_https` shells
**Files:** Create `rattle/crates/ntx_doh/`, `rattle/crates/ntx_https/`
**Interfaces:**
- Consumes: `ntx_h2`, `ntx_http_url`, `ntx_tls13`, `ntx_tls_rec`, `ntx_https_pin`, `ntx_netx`, `ntx_sock`, phase-1 `ntx_bits` for DNS wire.
- Produces:
- pure: `#[total] pub fn build_query_a(host: &[u8], id: u16) -> Vec<u8>`, `parse_response_a(&[u8]) -> Option<Vec<[u8; 4]>>` (+aaaa), per C; contracts pin question-name encoding and answer filtering (IN/A only, ignore extra answers past cap)
- U: `doh_lookup(host) -> Result<[u8;4]…>` pool over pinned HTTPS endpoints (pool table proved in phase-1 pin crate), `https_fetch(url) -> Result<Response>` one-shot over TLS13 client.
- [ ] **Step 1: DNS codec specs + KAT** vs `test/vectors/doh/` + `t_doh.c`.
- [ ] **Step 2: U lookups + pin enforcement** — refuse non-pinned/`http` downgrade (phase-1 `specs.is_pinned_https_url`).
- [ ] **Step 3: negative live test** — fake MITM proxy script under `test/interop/` reused: cert with rotated key must fail pin unless TOFU allowed.
- [ ] **Step 4: sabotage** — accept answer for wrong qname; skip pin check when cache hot. Fail.
- [ ] **Step 5: Commit** `feat(rattle): DoH and HTTPS shells over proved codecs`

### Task 5: `ntx_tracker` — announce scheduling + HTTP glue
**Files:** Create `rattle/crates/ntx_tracker/`
**Interfaces:**
- Consumes: `ntx_http`, `ntx_http_url`, `ntx_bits`, `ntx_bencode` (scrape), `ntx_netx`, `ntx_sock`, `ntx_doh`, `ntx_https`, `ntx_rng` (key/peer_id), `ntx_sys::now_ms` param'd.
- Produces:
- pure: `#[total] pub fn build_announce(ann: &AnnounceSpec, now_ms: u64) -> Vec<u8>` (path+query bytes), `#[total] pub fn parse_scrape(&[u8]) -> Option<Scrape>`, `#[total] pub fn next_at(last_ms: u64, interval_s: u32, min: u32) -> u64` (clamp table), retry/backoff fn; contracts per BEP 3 + C clamps in `ntx_tracker.c`/`ntx_session_trk.c`
- U glue: `TrackerJob { netx handle ids, url, state }`, `poll(now_ms) -> [Action]` where Action = Send(HttpReq)|Sleep(u64)|Done(AnnounceResp)
- specs: `specs.announce_url_of` (percent-encoding exact incl. infohash raw 20 bytes), `specs.interval_clamp`.
- [ ] **Step 1: specs/contracts** then table tests for clamp (interval 0, 30, 2^31; now near u64::MAX).
- [ ] **Step 2: announce bytes differential** — `gen_vectors.py tracker` mode vs `t_tracker*.c` fixtures: byte-equal.
- [ ] **Step 3: U glue** with retry ladder = proved fn over attempts vector.
- [ ] **Step 4: sabotage** — skip interval min clamp; url-encode infohash as hex instead of raw. Fail.
- [ ] **Step 5: Commit** `feat(rattle): tracker announce/scrape with proved schedule`

### Task 6: `ntx_dht` socket half + filter
**Files:** Create `rattle/crates/ntx_dht/`
**Interfaces:**
- Consumes: phase-1 `ntx_dht_wire`, `ntx_dht_rt`; `ntx_netx`, `ntx_sock`, `ntx_sys`.
- Produces:
- proved filter: `#[total] pub fn accept_response(rt: &RoutingTable, me: &NodeId, tid: u16, tok: &[u8;8], q: &Query, r: &Resp, now_ms: u64) -> Option<Accepted>` — token verify, tid match, self-entry strip, bad-source reject; contracts per phase-1 token spec
- U glue: `Dht { fd4, fd6, rt, lookups }`, `start/stop`, `input(buf, from, now_ms) -> [Action]` (Send/Timeout), `tick(now_ms) -> [Action]`, `lookup_peers(hash) -> [Peer]`, `announce(hash, port)`
- specs: `specs.accepted_of`.
- [ ] **Step 1: filter contracts + tests** — spoofed nodes (self addr, same source:port flood), token replay, tid swap — all `None` (Review Focus 6).
- [ ] **Step 2: U glue** mirrors `ntx_dht.c` state; persistence via bencode state file (proved codec roundtrip).
- [ ] **Step 3: live smoke** — dev bin bootstraps from C binary's node file on same box, exchanges ≥1 `find_node` with live node (interop fixture seeds list).
- [ ] **Step 4: sabotage** — accept any token length; insert self. Fail.
- [ ] **Step 5: Commit** `feat(rattle): DHT socket shell with proved response filter`

### Task 7: `ntx_pcp`, `ntx_proxy`, `ntx_tunnel`
**Files:** Create `rattle/crates/ntx_pcp/`, `rattle/crates/ntx_proxy/`, `rattle/crates/ntx_tunnel/`
**Interfaces:**
- Consumes: `ntx_bits`, `ntx_sock`, `ntx_netx`, `ntx_sys`, `ntx_rng` (nonce).
- Produces:
- pure: `pcp_build_map/pcp_parse_map`, `natpmp_build_map/natpmp_parse_map/parse_addr`, `pcp_ip_is_cgnat_or_private` — total, contracts = field roundtrips + result-code semantics (proved; timers proved separately: `#[total] pub fn renew_at(granted_s: u32, now_ms: u64) -> u64` = ½ lifetime per C)
- SOCKS5: `#[total] pub fn client_step(&mut Socks5, incoming: &[u8]) -> (Vec<u8>, Option<Ready>)` state machine total (methods, reply parse)
- U: tunnel glue connecting through proxy (mirrors `ntx_tunnel.c` virt fd mapping: proved mapping fn `virt_map(t: &Tunnel, virt_fd) -> Option<Underlying>`).
- [ ] **Step 1: codecs + tests** vs `test/vectors/pcp/` + `t_portmap*.c`.
- [ ] **Step 2: SOCKS5 machine** invariant per state; truncation fuzz table.
- [ ] **Step 3: live smoke** — PCP on LAN gw if present else `SKIP: no-pcp` explicit.
- [ ] **Step 4: sabotage** — ignore result code ≠ 0; socks accept unauth. Fail.
- [ ] **Step 5: Commit** `feat(rattle): PCP/NAT-PMP, SOCKS5, tunnel shells`

### Task 8: `ntx_session` — transition function
**Files:** Create `rattle/crates/ntx_session/`
**Interfaces:**
- Consumes: essentially every proved crate (btmsg, ext, utmeta, pex, merkle, hash_msg, piece, dht_wire/rt, store model, tracker pure half, nsec).
- Produces the heart (all total, pure):
- `pub struct Session { ... }` — Drop struct mirroring `ntx_session.h` minus fds (tokens replace them)
- `pub enum Event { PeerReadable{tok, bytes}, PeerWritable{tok}, Timer{kind, now_ms}, User(IpcCmd), ... }`
- `pub enum Action { Send{tok, bytes}, Close{tok}, Open{...}, Log{level, text}, ... }`
- `#[total] pub fn step(s: &mut Session, e: &Event) -> Vec<Action>` + per-area sub-steps (`peer_step`, `data_step`, `trk_step`, `pe_step`…) each with invariants
- specs: `specs.no_lost_request` (every Request either answered or cancelled within ledger window — where provable, else test-pinned), `specs.choke_fairness`, `specs.piece_progress_monotone` (verified-bytes never decrease).
- [ ] **Step 1: state/data model** + `piece_progress_monotone` proved (spec over action log).
- [ ] **Step 2: peer sub-machine** (handshake via nsec/btmsg, choke/unchoke opt Unblock algorithm port of C `t_unchoker`-style tests; bitfields via phase-1 `bitfield_*`).
- [ ] **Step 3: request/pipe shaping** — mirror `t_session_shaping.c` cases as tests; per-tick action budget proved (Review Focus 3).
- [ ] **Step 4: tracker/dht/pe/timer wiring** with `now_ms` param everywhere; timers table-tested.
- [ ] **Step 5: golden replay** — `gen_vectors.py session` mode: C test harness dumps Event streams (peer bytes + timers) from `t_session*.c` into fixtures; Rattle replays stream, asserts byte-equal Action stream vs C recorded outputs.
- [ ] **Step 6: sabotage** — serve unverified piece; double-fulfil request. Fail.
- [ ] **Step 7: Commit** `feat(rattle): proved session transition function`

### Task 9: `ntx_share` — hashing plan + announce
**Files:** Create `rattle/crates/ntx_share/`
**Interfaces:**
- Consumes: `ntx_session` model types, `ntx_store` model, `ntx_merkle`, `ntx_torrent_meta`, `ntx_tracker` pure, `ntx_http_url`.
- Produces: `#[total] pub fn hash_plan(done: &[bool], order: &[u32]) -> Option<u32>` (next piece), `#[total] pub fn pct(done: &[bool]) -> u32`, share-add validation (file exists check is U; layout/meta proof P), announce parity with C `ntx_share.c` (proved pure half), `share_serving` gate = `complete_ok`.
- [ ] **Step 1: specs/tests** — pct edges (0, all, u32 rounding), plan terminates/terminates-when-done.
- [ ] **Step 2: wire U announce** via tracker shell; `--share` end-to-end smoke in Task 12.
- [ ] **Step 3: sabotage** — serve while HASHING. Fail.
- [ ] **Step 4: Commit** `feat(rattle): share hashing plan`

### Task 10: `ntx_cli`, `ntx_ipc`, `ntx_stats`, `ntx_diag`
**Files:** Create `rattle/crates/ntx_cli/`, `rattle/crates/ntx_ipc/`
**Interfaces:**
- Consumes: `ntx_bits`, bencode, `ntx_magnet`, `ntx_http_url` (arg validation), `IpcCmd` defined in `ntx_session` (Task 8) — this task's `ipc_parse` produces that type.
- Produces:
- P: `#[total] pub fn parse_args(argv: &[Vec<u8>]) -> Result<Config, CliErr>` (full flag table from `src/ntx_main.c` + `ntx_cli.c` incl. proxy spec parse per `ntx_proxy_parse_spec`), `#[total] pub fn ipc_parse(line: &[u8]) -> Option<IpcCmd>`, `#[total] pub fn hello_json(build: &[u8]) -> Vec<u8>`, `stats_json` — byte-exact vs C format strings
- U: print lines to stdout, status line update, ipc reader over stdin
- [ ] **Step 1: arg table tests** vs `test/cli_errors.sh` expectations (each case = one test, exit-code mapping pinned).
- [ ] **Step 2: IPC json differential** — C golden strings byte-equal (json escape, hex40 cases).
- [ ] **Step 3: sabotage** — accept duplicate flag where C errors; forget json escape of quote. Fail.
- [ ] **Step 4: Commit** `feat(rattle): CLI parse and IPC codecs`

### Task 11: `ntx_bin` — pump + main
**Files:** Create `rattle/crates/ntx_bin/{BUILD.bazel,src/main.rt,src/pump.rt}`, `crates/ntx_bin` dev variant like spike_bin
**Interfaces:**
- Consumes: everything.
- Produces: `#[unconfined] fn main()`: config → netx pump ↔ session `step`/`Action` loop → store → dht/tracker/doh shells; token table maps Action tok → fd; graceful quit + exit codes per C.
- [ ] **Step 1: pump loop** with per-tick budget (proved `schedule` from Task 3).
- [ ] **Step 2: dev bin torrent smoke** — local seed only: second instance of *C* binary seeds a fixture torrent on loopback (no trackers, no dht), Rattle downloads byte-equal and verifies merkle both v1+v2 fixtures.
- [ ] **Step 3: sabotage** — pump ignores Writable (write queue stall). Fail via smoke timeout.
- [ ] **Step 4: Commit** `feat(rattle): unconfined pump and main`

### Task 12: Live parity run (spec Phase-3 exit)
- [ ] **Step 1:** same-flags run against public fixture torrent (same one `test/interop/` uses) with real trackers + DHT on this box; both binaries (C and Rattle) complete + seed 120 s; compare per-peer stats lines shape.
- [ ] **Step 2:** fd-count watch clean (Review Focus 1); no >64 s stall (FS3).
- [ ] **Step 3:** record timings/output in `.superpowers/sdd/…/phase3-live.md`.
- [ ] **Step 4: Commit** `test(rattle): phase 3 live parity green`

### Task 13: Phase 3 gate
- [ ] **Step 1:** `make -C rattle prove` green, no axioms; `unconfined` grep table per crate committed in `rattle/UNCONFINED.md`.
- [ ] **Step 2:** size ratchet updated; `make -C rattle size` green.
- [ ] **Step 3:** sabotage ledger complete (all tasks).
- [ ] **Step 4: Commit** `chore(rattle): phase 3 gate green` + push.
