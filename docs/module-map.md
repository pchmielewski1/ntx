# Module map (`src/`)

Every file under `src/`, grouped by directory, with its responsibility. Layering and data flow are described in [architecture.md](architecture.md).

The build compiles every `src/**/*.c` into one binary (`make ntx`). Most unit tests `#include` the `.c` files they need instead of linking against the tree (see [testing.md](testing.md)); that is why a few modules use weak stubs for optional neighbours (for example the DoH stubs in `ntx_sock.c` and the DHT entry point in `ntx_netx.c`).

## `src/`

| File | Responsibility |
|------|----------------|
| `ntx_main.c` | Command-line parsing, `main` loop, signal handling, `--stats-json` output and the stdin control pump |

## `src/core/` — session, torrents, peers, storage

| File | Responsibility |
|------|----------------|
| `ntx_config.h` | `ntx_config` (command-line options as a struct) and `NTX_VERSION` |
| `ntx_time.h` | `ntx_mono_ms()`, the monotonic millisecond clock used everywhere |
| `ntx_session.h` | Public session API: init/free, add magnet / `.torrent`, pause/remove, snapshot, tracker pumps, quit |
| `ntx_session_internal.h` | `struct ntx_session`, the peer-phase and message-id enums, tuning constants and the declarations shared between the `ntx_session_*.c` files |
| `ntx_session.c` | Session lifecycle, 100 ms tick, torrent slots (add/remove/pause), peer slot allocation, outbound dial policy, accept path, metainfo-ready hook |
| `ntx_session_peer.c` | Per-peer socket I/O, outbound buffering, BitTorrent message parsing and dispatch, connection/handshake/idle timeouts, BEP52 hash exchange (serving requests, the request pump for pure-v2 piece layers, receiving `hashes`) |
| `ntx_session_pe.c` | NSEC (PQC peer channel) session glue (`sp_nsec_*`, `sp_setup_phave`, ...): every peer byte enters via `sp_nsec_pump` and leaves via `ntx_nsec_seal`; there is no plaintext peer path |
| `ntx_session_bt_hs.c` | BitTorrent handshake build/verify, promotion of a peer to the OK phase, per-peer polling of OK peers |
| `ntx_session_data.c` | Download and upload logic: request scheduling (rarest-first, endgame), block receive and piece verification queue, serving requests, rate limiting, choke/unchoke, seed-ratio, resume verification |
| `ntx_session_meta.c` | `ut_metadata` (BEP9) state per torrent: request pump, piece assembly and info-hash check when fetching, serving the info dict to other peers |
| `ntx_session_pex.c` | `ut_pex` (BEP11) receive and periodic send |
| `ntx_session_trk.c` | Tracker scheduling: UDP (BEP15) and HTTP(S) announces, retries, dead-tracker accounting, `event=stopped` on exit, peer boosting |
| `ntx_session_stats.c` | Builds the `ntx_stats` snapshot (per-torrent and global) and the phase strings |
| `ntx_session_vlog.c` | Verbose per-peer / per-request log lines |
| `ntx_session_webseed.c` | HTTP(S) webseed (BEP19) block fetch for magnets with `ws=` / `as=` |
| `ntx_pieceblk.c` | Per-piece 16 KiB block bitmaps and in-flight request bookkeeping |
| `ntx_peer.h`, `ntx_peer.c` | `ntx_peer` state (choke/interest flags, remote bitfield, outstanding requests) and the adaptive request pipeline depth |
| `ntx_dial_bo.h` | Redial back-off table for outbound peer addresses (header-only, no I/O) |
| `ntx_pex_tx.h`, `ntx_pex_tx.c` | Per-torrent queue of outbound PEX added/dropped events |
| `ntx_torrent.h`, `ntx_torrent.c` | Torrent state (`ntx_torrent`), metainfo loading, piece completion and hash verification, rarity counters, piece pick, peer ban |
| `ntx_torrent_meta.c` | Metainfo version detection and info-hash computation (SHA-1 for v1, SHA-256 for v2) |
| `ntx_torrent_v2.h`, `ntx_torrent_v2.c` | BEP52 file-tree parsing into a flat file table |
| `ntx_torrent_v2_layers.c` | BEP52 `piece layers` validation and packing into the layout used for verification |
| `ntx_merkle.h`, `ntx_merkle.c` | BEP52 SHA-256 Merkle trees: piece/file roots and proof ingestion |
| `ntx_hash_msg.h`, `ntx_hash_msg.c` | Codec for the BEP52 hash-exchange messages (`hash request` 21, `hashes` 22, `hash reject` 23) |
| `ntx_store.h`, `ntx_store.c` | On-disk storage: single- and multi-file layout, piece map, piece read/write/verify, resume detection |
| `ntx_session_priv.c` | BEP 27 dial and extension-handshake policy (design §4): private torrents dial tracker-sourced addresses only and refuse PEX/DHT. Inbound accepts never pass through it — BEP 27 restricts initiation only |
| `ntx_session_portmap.h`, `ntx_session_portmap.c` | NAT-PMP/PCP port-mapping driver for shares (design §8): default-gateway discovery from the route files, PCP-then-NAT-PMP per family, nonce and retransmission clock, source-address checks, lifetime and renewal, CGNAT detection. Enum values are the JSON `port_map` numbers verbatim |
| `ntx_share.h`, `ntx_share.c` | Public contract of `--share` (design §5): synchronous pre-flight checks (open, `S_ISREG`, size, name, tracker table, free slot, store dir created and proven writable), hashing loop, slot lifecycle, change detection, failure reasons |
| `ntx_share_meta.h`, `ntx_share_meta.c` | Incremental hasher and private hybrid v1 + v2 metainfo builder (design §5.2, §5.3): piece-length choice in 16 KiB–64 MiB under `NTX_SHARE_MAX_PIECES`, `private = 1`, random salt key |
| `ntx_share_out.h`, `ntx_share_out.c` | Magnet builder (single length bound, R31), atomic `.torrent` writer at mode `0600` and share name checks (design §5.4) |
| `ntx_utf8.h` | UTF-8 primitives where code cuts a name by byte count or puts one on the wire (R8): strict validation so a byte cut never lands inside a multi-byte character and JSON output stays decodable. Static-inline header (no util `.c` in the unity build), consumers: core stats, ui CLI, ui IPC |

## `src/net/` — event loop, sockets, transports

| File | Responsibility |
|------|----------------|
| `ntx_netx.h`, `ntx_netx.c` | epoll event loop and timer heap; TCP/UDP listeners (v4 and v6); shared UDP socket classified to DHT; connection routing (tunnel → SOCKS5 → raw TCP) |
| `ntx_addr.h`, `ntx_addr.c` | `ntx_addr` (IPv4/IPv6), comparison, formatting, and the "special address" predicate used to refuse loopback/link-local/multicast peers |
| `ntx_sock.h`, `ntx_sock.c` | Socket helpers: create/bind/listen/connect for TCP and UDP (v4/v6), port-range bind, host resolution through DoH (no system resolver) |
| `ntx_proxy.h`, `ntx_proxy.c` | SOCKS5 client state machine (CONNECT and UDP ASSOCIATE) and `--proxy=` parsing |
| `ntx_tunnel.h`, `ntx_tunnel.c` | Client for the NTX2 tunnel: an encrypted (ML-KEM-1024 ephemeral FS + HKDF-SHA384 + AES-256-GCM), multiplexed connection that carries peer TCP connections as virtual fds; unauthenticated as peer identity, NTX1 refused fail-closed |
| `ntx_tls13.h`, `ntx_tls13.c` | CNSA 2.0 TLS 1.3 client (the only profile, Task 8/11): suite `0x1302` only, groups `MLKEM1024`/`SecP384r1MLKEM1024`, `ML-DSA-87` sigalgs only, SHA-384 key schedule (RFC 9846/RFC 10024), AES-256-GCM record layer, ML-DSA SPKI certverify + pin/TOFU check, application data I/O |
| `ntx_tls_rec.h`, `ntx_tls_rec.c` | Shared socket I/O, fetch budget and SPKI helpers for the CNSA client (DER/SPKI walk: `find_spki` / `ntx_tls_spki_from_cert`) — split out of `ntx_tls.c`, which Task 11 deleted with the TLS 1.2 record layer and PRF |

## `src/proto/` — wire formats and protocol logic

| File | Responsibility |
|------|----------------|
| `ntx_bencode.h`, `ntx_bencode.c` | Strict bencode parser with depth/size limits, plus a small dict builder |
| `ntx_magnet.h`, `ntx_magnet.c` | Magnet URI parsing (`xt` btih/btmh, `dn`, `tr`, `ws`, `as`) |
| `ntx_wire.h` | Big-endian read/write helpers |
| `ntx_btmsg.h`, `ntx_btmsg.c` | Builders for the core BitTorrent messages (choke, interested, have, bitfield, request, piece, cancel, keep-alive) |
| `ntx_ext.h`, `ntx_ext.c` | BEP10 extension framing and extension handshake |
| `ntx_utmeta.h`, `ntx_utmeta.c` | `ut_metadata` (BEP9) message encode/decode |
| `ntx_pex.h`, `ntx_pex.c` | `ut_pex` (BEP11) payload parse and build, IPv4 and IPv6 |
| `ntx_nsec.h`, `ntx_nsec.c` | NSEC: the PQC peer channel — NTXSEC Msg A/B/C handshake (ephemeral ML-KEM-1024 + P-384 ECDH + per-connection ML-DSA-87, FIPS 204 deterministic sign) and the AES-256-GCM record layer (`ntx_nsec_seal`/`open`, seq-replay/tag protection); every peer byte, MSE-era plaintext included, is refused fail-closed |
| `ntx_tracker.h`, `ntx_tracker.c` | UDP tracker (BEP15) packet build/parse, compact peer lists (v4 and v6), HTTP announce URL builder and response parser |
| `ntx_http.h`, `ntx_http.c` | Blocking HTTP/1.1 GET and Range GET (also dispatches `https://`), proxy-aware connect, tracker-reply dictionary parsing |
| `ntx_http_url.h`, `ntx_http_url.c` | `http://` / `https://` URL parser (rejects control bytes) |
| `ntx_https.h`, `ntx_https.c` | HTTPS transport: connect, TLS handshake with pin lookup, HTTP/1.1 response parsing including chunked bodies |
| `ntx_https_pin.h`, `ntx_https_pin.c` | SPKI pin pool, pin file loader, wildcard host matching, TOFU store |
| `ntx_https_pins.h` | Pin-pool entry types |
| `ntx_doh.h`, `ntx_doh.c` | DNS-over-HTTPS client (RFC 8484): A and AAAA lookups over pinned TLS with failover across a built-in resolver pool |
| `ntx_doh_pins.h` | The built-in DoH resolver addresses and their SPKI pins |
| `ntx_h2.h`, `ntx_h2.c` | Minimal HTTP/2 client used for a single DoH POST |
| `ntx_dht.h`, `ntx_dht.c` | DHT node (BEP5 with BEP32 IPv6): bootstrap, queries and responses, peer store, announce tokens, iterative `get_peers`, node-ID persistence |
| `ntx_dht_msg.h`, `ntx_dht_msg.c` | DHT KRPC message encode/parse and compact node/peer formats |
| `ntx_dht_rt.h`, `ntx_dht_rt.c` | Routing table (K = 8, 16 fixed buckets keyed by the top 4 XOR bits) |
| `ntx_dht_lookup.h`, `ntx_dht_lookup.c` | Iterative lookup state (candidate set, parallelism, termination) |
| `ntx_dht_tid.h`, `ntx_dht_tid.c` | Outstanding-transaction table |
| `ntx_dht_token.h`, `ntx_dht_token.c` | Announce token issue and verification |
| `ntx_dht_xor.h` | XOR distance and common-prefix helpers (header-only) |
| `ntx_pcp.h`, `ntx_pcp.c` | PCP (RFC 6887) and NAT-PMP (RFC 6886) codecs: pure byte transformers, no sockets, no state, no allocation. `pcp_build_map`/`pcp_parse_map`, `natpmp_build_*`/`natpmp_parse_*`, `pcp_ip_is_cgnat_or_private`; the session driver owns socket, nonce and clock |
| `ntx_share_trackers.h`, `ntx_share_trackers.c` | Built-in HTTPS share-tracker table (design §6): host + SPKI pin pairs, generated by `make pins-update`; `--share` is gated off below `NTX_SHARE_MIN_TRACKERS` usable hosts |

## `src/crypto/` — primitives (no external library)

| File | Responsibility |
|------|----------------|
| `ntx_sha1.h`, `ntx_sha1.c` | SHA-1 (BitTorrent v1 info-hashes only — carve-out, inventory §11) |
| `ntx_sha256.h`, `ntx_sha256.c` | SHA-256 (BEP52 v2 hashes; not a protection digest) |
| `ntx_sha3.h`, `ntx_sha3.c` | SHA3-256/384 and SHAKE128/256 (FIPS 202) — the PQC hashing core |
| `ntx_sha512.h`, `ntx_sha512.c` | SHA-512 and SHA-384 (the CNSA protection digests; SHA-384 = truncated SHA-512) |
| `ntx_hmac.h`, `ntx_hmac.c` | HMAC-SHA256 and HMAC-SHA384 (one-shot and incremental; the SHA-384 sections are gated behind `NTX_WITH_SHA384`, Task 8 macro contract) |
| `ntx_hkdf.h`, `ntx_hkdf.c` | HKDF-SHA256 and HKDF-SHA384 (RFC 5869; `NTX_WITH_SHA384` gate as above) |
| `ntx_aes.h`, `ntx_aes.c` | AES-256 key schedule + AES-256-GCM (the sole AEAD; shared GHASH/CTR core). AES-128 CTR/GCM were dead after the CNSA cutover and deleted in the Task 12 primitive audit |
| `ntx_mlkem.h`, `ntx_mlkem.c` | ML-KEM-1024 (FIPS 203): keypair/encap/decap + `mlkem1024_check_ek` (§7.2 modulus check) |
| `ntx_mldsa.h`, `ntx_mldsa.c` | ML-DSA-87 (FIPS 204): deterministic sign (`rnd=NULL`), verify, keypair, SPKI pk parse (RFC 9881) |
| `ntx_p384.h`, `ntx_p384.c` | P-384 ECDH / ECDSA verify and public-key validation (SP 800-56A checks; RFC 10024 hybrid group) |
| `ntx_rng.h`, `ntx_rng.c` | Random bytes from `/dev/urandom` through a refilled pool |
| `ntx_bignum.h`, `ntx_bignum.c` | Big-endian big integers and the Montgomery core (variable-time modexp for public values, constant-time ladder for secret exponents) |
| `ntx_ct.h` | Constant-time helpers and a non-elidable `ntx_wipe` (header-only) |

## `src/ui/` — status line, JSON, diagnostics

| File | Responsibility |
|------|----------------|
| `ntx_stats.h`, `ntx_stats.c` | `ntx_stats` snapshot types and the JSON status emitter |
| `ntx_cli.h`, `ntx_cli.c` | Human-readable status line for the terminal |
| `ntx_ipc.h`, `ntx_ipc.c` | JSON control channel: line framer, command parser, string escaping, `hello` line |
| `ntx_ipc_dispatch.c` | Executes parsed control commands against the session |
| `ntx_diag.h`, `ntx_diag.c` | Mirror of diagnostic output into the `--verbose` / `--log=` file |

## Notes

- The DHT is a simplified BEP5 implementation: fixed 16-bucket routing table, K = 8, no dynamic bucket splitting.
- The TLS client speaks only the CNSA 2.0 profile (Task 8/11): TLS 1.3, `TLS_AES_256_GCM_SHA384` (`0x1302`) first and only, groups `MLKEM1024`/`SecP384r1MLKEM1024`, `ML-DSA-87` signature algorithms only, SHA-384 trust anchors. TLS 1.2, X25519, P-256 ECDSA, RSA and RC4 were deleted, not disabled. There is no TLS server and peer connections never use TLS.
- Peer connections use NSEC (NTXSEC): ephemeral ML-KEM-1024 + P-384 + per-connection ML-DSA-87, AES-256-GCM record layer. MSE/PE and the plaintext handshake fallback were deleted in Task 10/11; `--compat-peers` is a hard error.
- The release binary is signed with ML-DSA-87 via `tools/ntx_sign.c` (`make sign` / `make verify-sig`; key custody in [releasing.md](releasing.md)).
