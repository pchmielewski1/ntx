# Command line and status line

This page describes the `ntx` command line, its exit codes and the one-line status display.
The code is the reference: `src/ntx_main.c` (option parser), `src/ui/ntx_cli.c` (status line),
`src/core/ntx_session_stats.c` (phases and counters). The machine-readable mode
(`--stats-json`) is specified in [json-api.md](json-api.md).

## Synopsis

```
ntx [options] <magnet | link.txt | file.torrent>
ntx [options] --share=PATH [--share-from=LINK.torrent]
```

Exactly one torrent source is expected — a positional argument, or `--share`:

| Argument | Meaning |
|----------|---------|
| `magnet:?xt=urn:btih:...` | A magnet link (any argument starting with `magnet:`). `urn:btmh:` (BitTorrent v2) is accepted too. |
| `something.torrent` | A metainfo file (any argument ending in `.torrent`). |
| any other non-option argument | A text file whose **first line** is a magnet link (for example `link.txt`). |
| `--share=PATH` (second form) | A single local file to seed. It is a torrent source, so no magnet, `.torrent` or link file may accompany it; `--share-from` is its only companion. Option row: [Options](#options), behaviour: [Private shares](#private-shares). Hidden from `--help`, and refused at start-up, in a build with too few pinned share trackers. |
| none | Only valid together with `--stats-json`; the torrent is then added later with the `add` command. |

Rules worth knowing:

- Options that take a value must be written `--option=value`. `--store-dir DIR` is not supported (`DIR` would be read as a text file and rejected).
- If both a magnet and a `.torrent` file are given, the magnet is used and the `.torrent` is ignored. If several arguments of the same kind are given, the last one wins. A second text file after a magnet is an error (`unexpected argument`).
- The command line is validated strictly: a typo is an error, never silently ignored.

## Options

Defaults are those of `ntx_main.c`. `ntx --help` prints the same list.

| Option | Default | Behaviour |
|--------|---------|-----------|
| `--store-dir=DIR` | `downloads` | Directory for downloaded data. Also holds `https_tofu.bin` and, with `--dht`, `ntx_dht_state`. Created on demand — also for `--share`, whose `.torrent` destination is created and proven writable before hashing starts. Layout: [storage.md](storage.md). |
| `--port-lo=N` | `6881` | First port of the listen range (`0`-`65535`). |
| `--port-hi=N` | `6891` | Last port of the listen range (`0`-`65535`). |
| `--max-peers=N` | `128` | Cap on peer connections the session opens (outbound dials, counted over all torrents). `0` means the default. The practical ceiling is 128, the size of the connection table. Incoming connections are accepted while table slots are free (at most 8 per remote address). Range `0`-`2147483647`. |
| `--proxy=socks5:HOST:PORT` | off | Route peer TCP connections and HTTP(S) tracker / web seed requests through a SOCKS5 proxy. The `socks5:` prefix is optional (`--proxy=HOST:PORT` works). `HOST` cannot be an IPv6 literal; the port must be `1`-`65535`. With `--utp`, uTP datagrams use SOCKS5 UDP ASSOCIATE. UDP trackers are skipped in this mode. |
| `--tunnel=HOST:PORT` | off | Route peer TCP connections through an NTX2 tunnel (a custom framing protocol — ML-KEM-1024 forward secrecy + AES-256-GCM, legacy NTX1 refused; see [network.md](network.md)). Takes priority over `--proxy` for peers. HTTP(S) trackers and web seeds use `--proxy` if given, otherwise connect directly. UDP trackers are skipped in this mode. |
| `--down-limit=B/s` | `0` | Download limit in bytes per second of block payload; `0` = unlimited. Values above 2^40 are treated as unlimited. |
| `--up-limit=B/s` | `0` | Upload limit, same rules. |
| `--smooth` | off | For each direction whose limit is still `0`: set 128 KiB/s down, 32 KiB/s up. Explicit limits win. |
| `--dht` | off | Enable the Mainline DHT (IPv4 + IPv6, shares the listen port over UDP). Cannot be combined with `--proxy` or `--tunnel`. |
| `--utp` | off | Enable uTP (BEP 29) on the shared UDP socket. Outbound dials go over uTP first; a dial still unanswered after `NTX_UTP_DIAL_MS` (1500 ms) is retried over TCP. After 40 such misses without a single working uTP peer the session stops trying uTP first. Incoming uTP connections are accepted. If the UDP port cannot be bound, uTP stays off. Not used when a tunnel is established. Details: [network.md](network.md). |
| `--compat-peers` | on | Allow plaintext BitTorrent when message-stream encryption (MSE/PE) fails. The flag is accepted for explicitness; it is already on by default and there is no option to turn it off. |
| `--allow-local-peers` | off | Also dial peer addresses that are normally refused: `0.0.0.0/8`, loopback, link-local (`169.254.0.0/16`, includes the cloud metadata address), multicast / reserved (`224.0.0.0` and above) and the IPv6 equivalents (`::`, `::1`, `fe80::/10`, `ff00::/8`, IPv4-mapped forms of the above). The filter applies to outbound dials, whatever the source of the address (tracker, PEX, DHT, holepunch). Private LAN ranges (RFC 1918, IPv6 ULA) are never blocked. |
| `--share=PATH` | none | Share a single regular file. `ntx` hashes it, writes a private hybrid `.torrent` into the store directory, announces on the built-in pinned HTTPS share trackers, seeds and prints the magnet link on stdout. `PATH` may be a symlink; the target must be a regular file of size > 0. `--share` is a torrent source, so it cannot be combined with a magnet, a `.torrent` or a link file, and it cannot be given twice. The file is opened read-only, kept open for the whole share and never written to. Everything decidable about the request is decided before a byte is hashed and exits `1` as `ntx: cannot share <path>: <reason>`: an unreadable, non-regular or empty file, a rejected name, a rejected `--share-from`, no free slot, a `--store-dir` that cannot be created (`0700`) or written, and a file so large that no piece length in `16 KiB`-`64 MiB` keeps it within `NTX_SHARE_MAX_PIECES` (32 768 pieces) — `file too large to share`. The `started` announce, and with it the magnet, waits at most 4 s for the port mapping. Details: [storage.md](storage.md), [network.md](network.md#share-trackers-and-pinned-keys). |
| `--share-from=FILE.torrent` | none | Re-share under an existing link: the name, piece length and both hash lists are taken from `FILE.torrent` and the file is hashed and compared against them instead of producing a new metainfo, so the magnet does not change. Only valid together with `--share=`, and it cannot be given twice. The name on disk may differ — the name **inside** `FILE.torrent` is the one the share keeps. `FILE.torrent` must be readable, non-empty and at most 4 MiB, must parse as bencode, and must describe a private, single-file **hybrid** (v1 + v2) torrent whose `length` equals the file's size, whose `piece length` is a power of two in `16 KiB`-`64 MiB` with exactly `ceil(size / piece length)` SHA-1 `pieces` hashes, and — above one piece — which carries the BEP 52 `piece layers`. Anything else, a v1-only or multi-file `.torrent` included, is a synchronous failure: `ntx: cannot share <path>: invalid share argument`, exit `1`. The bytes are only compared once the file has been hashed, so file/metainfo mismatch surfaces later as `changed`. The `.torrent` is read and never rewritten, and the magnet is rebuilt from the currently pinned tracker list, so a re-share follows key rotation. |
| `--port-map` | automatic with a share | Ask the default gateway for a NAT-PMP/PCP port mapping of the listen port (PCP first, NAT-PMP after a version mismatch — IPv4 only; over IPv6 the router is asked with PCP alone, since RFC 6886 has no IPv6 form, and a v6 grant is kept only when it forwards the listen port unchanged). Mapping already runs automatically while a share is live; this flag turns it on for a session without one too, from the moment the session starts, and the mapping is then held for the whole run — removing the last share does not release it. Refused together with `--proxy` or `--tunnel`. Per-family verdicts: `port_map` / `port_map6` in the JSON stats, `map:` / `map6:` in the status line ([json-api.md](json-api.md), [Diagnostic tags](#diagnostic-tags)). |
| `--no-port-map` | off | Never map a port, even while sharing. Mutually exclusive with `--port-map`. |
| `--no-https-tofu` | TOFU on | Disable trust-on-first-use pinning for HTTPS hosts. Hosts without a built-in or file pin are then refused. |
| `--https-pin-file=PATH` | none | Extra SPKI pins. One pin per line: `host 64-hex-digits` (SHA-256 of the leaf SubjectPublicKeyInfo). `host` is exact or `*.suffix` (does not match the bare suffix). Lines starting with `#` are comments; at most 16 pins are read. A missing or unreadable file is silently ignored. |
| `--stats-json` | off | Print NDJSON on stdout instead of the status line and accept commands on stdin. See [json-api.md](json-api.md). |
| `--verbose`, `-v` | off | Detailed diagnostics. They go to stderr and are mirrored into `ntx-verbose.log` in the working directory (truncated at each start). |
| `--log=FILE` | none | Use `FILE` instead of `ntx-verbose.log` and open the log even without `--verbose`. Detailed messages still require `--verbose`; without it the file only receives the always-on messages and the status lines. |
| `-h`, `--help` | | Print usage to **stdout**, exit `0`. |
| `-V`, `--version` | | Print `ntx 0.1.0` (the `NTX_VERSION` constant) to stdout, exit `0`. Checked before anything else, wherever it appears. |

### Listen port

TCP is bound on the first free port in `[--port-lo, --port-hi]`. A reversed range is swapped; `--port-lo=0 --port-hi=0` asks the kernel for an ephemeral port; a lower bound of `0` with a non-zero upper bound starts at `1`. If the whole range is busy, an ephemeral port is used. An IPv6 listener is bound on the same port when free, otherwise on an ephemeral one. UDP (DHT, uTP) uses the exact TCP port; if that is busy, uTP is off and the DHT uses its own socket. The chosen port is reported as `port` in the JSON stats.

### Proxies, DNS and privacy

- `--proxy` and `--tunnel` never fail open at parse time: a malformed value is a fatal error (exit `2`), so `ntx` cannot start talking directly when you asked for a proxy.
- If a tunnel is configured but not established at connect time, peer connections fall through to the proxy or to a direct connection (see [network.md](network.md)).
- DNS-over-HTTPS lookups connect directly to the pinned resolver addresses; they are **not** routed through `--proxy` or `--tunnel`.
- Tor/VPN are external: point `--proxy` at a local SOCKS5 daemon (for example `socks5:127.0.0.1:9050`) or use an OS-level VPN. `ntx` does not embed Tor.

### Private shares

Design:
[superpowers/specs/2026-11-08-private-share-design.md](superpowers/specs/2026-11-08-private-share-design.md);
`§` references below are sections of that document.

`--share=PATH` turns the session into a seeder for one local file. What happens, in order:

1. Synchronous checks (open, `S_ISREG`, size, name, tracker table, a free slot) and
   the `.torrent` destination: `<store-dir>` is created if missing (mode `0700`, since
   it will hold access keys) and proven writable — all before a single byte is hashed. A
   failure here is fatal: `ntx: cannot share <path>: <reason>` on stderr, exit `1`.
2. The file is hashed (phase `hash`, `@hash` in the status line). `ntx` holds the
   descriptor for the whole share, so renaming or unlinking the path does not break it.
3. A private hybrid (v1 + v2) torrent is built and written to
   `<store-dir>/<name>-<8 hex of ih>.torrent` with mode `0600`; the info dictionary
   carries `private = 1` and a 16-random-byte `ntx salt` key, so two shares of the
   same bytes get different links ([protocol.md](protocol.md), [storage.md](storage.md)).
4. The share is announced on the built-in pinned HTTPS share trackers only — no DHT,
   no PEX, no holepunch, no non-tracker dials
   ([network.md](network.md#share-trackers-and-pinned-keys)). Peer connections for the
   slot require message-stream encryption.
5. Once at least one share tracker answers, the share is ready: the magnet link goes
   to **stdout** and the note `ntx: shared — <name> (torrent <path>)` to stderr.
   `ntx --share=FILE > link.txt` therefore produces a file `ntx` itself accepts.
   The write is checked: if stdout refuses the line (`ntx --share=FILE > /dev/full`,
   or a pipe whose reader has gone), there is no `shared —` note and no exit `0`.
   Instead stderr gets `ntx: cannot write the magnet to stdout errno=<n> — the link
   was not written` and the run ends with exit `1`, because a share whose link never
   arrived has not done the one job `--share` was asked for. (SIGPIPE is ignored, so
   a dead reader is reported as an error and never as a signal death.)

Behaviour worth knowing:

- The file is opened read-only and is never written to. Its `st_dev`, `st_ino`, `st_size`,
  `st_mtime` and `st_ctime` are recorded at that moment, re-`fstat`ed when hashing ends and then
  once a second; a change ends the share — the row shows `shr!`, peers are choked, a `stopped`
  announce is sent, and CLI mode exits `1` with `ntx: share failed: the file changed while
  sharing`. A file edited *while* it is being hashed never gets a `.torrent` written or a magnet
  printed.
- Share slots are exempt from the upload-ratio cap: `--share` seeds until the file
  changes or the process is stopped, whatever `--up-limit` or the ratio does to a
  normal seed.
- If nothing is ready after 60 s, one diagnostic goes to stderr:
  `ntx: share <name> not ready after 60s: trackers ok=X dead=Y pinned=Z of W`. When
  every share tracker failed its pin check the wording instead says
  `ntx: share <name>: keys in this ntx build are out of date or a MITM is in progress; update ntx`.
- Dead share trackers are revived with a backoff that starts at 5 minutes and doubles
  up to 60 minutes. A tracker rejected for a bad SPKI pin is never retried in the
  session.
- `--port-map` / `--no-port-map` decide whether `ntx` asks the gateway for an external
  port while the share runs (design §8); the public swarm is never mapped. Port
  mapping is on by default whenever a share is live and off otherwise. The mapping
  never holds up the magnet: `started` waits for it at most 4 s, then goes out on the
  listen port, and a mapping granted later re-announces with the external port.
- With `--share-from` the sequence above changes in two places. Step 1 additionally reads and
  accepts or rejects the `.torrent` (see the option row), and step 3 neither builds nor
  writes a metainfo — the `.torrent` on disk is kept exactly as it is and only the magnet
  is rebuilt, from the currently pinned tracker list. The file is hashed either way; under
  `--share-from` the hashes are compared instead of published, and a mismatch is the
  `changed` failure, never a share under a wrong link. Under `--stats-json`, where two shares can
  live in one session, sharing the same `.torrent` twice fails the second attempt with
  `this torrent is already shared as <name>`, where `<name>` is the name the first share is
  published under — one info hash may live in exactly one slot — and leaves the
  first share untouched.

## Validation and exit codes

| Exit code | Meaning |
|-----------|---------|
| `0` | Normal end (`Ctrl+C`, `SIGTERM`, or the `quit` command), `--help`, `--version`. |
| `1` | The program started but could not continue: invalid magnet link, unreadable or invalid `.torrent`, or an initialisation failure (random source, sockets, memory). |
| `2` | Command-line error, or no torrent source without `--stats-json`. |

On exit `0` after a signal, `ntx` sends a best-effort `stopped` announce to trackers (bounded to about 3 seconds in total) and prints a final summary line (not in `--stats-json` mode).

Command-line errors (exit `2`) are reported on stderr, followed by `ntx: try '<argv0> --help'`:

| Situation | Message |
|-----------|---------|
| no arguments | usage text on stderr (no hint line) |
| unknown option, including typos | `ntx: unknown option '--dth'` |
| numeric value that is not plain decimal digits (empty, sign, space, hex, suffix such as `10k`), overflows, or exceeds its range | `ntx: invalid value for --port-lo: 'abc' (expected an integer 0..65535)` |
| malformed `--proxy` (other scheme, missing or zero port, text after the port) | `ntx: invalid --proxy value '...' (expected socks5:HOST:PORT)` |
| malformed `--tunnel` | `ntx: invalid --tunnel value '...' (expected HOST:PORT)` |
| `--dht` together with `--proxy` or `--tunnel` | `ntx: --dht cannot be combined with --proxy/--tunnel (DHT traffic is UDP and would bypass them)` |
| `--share` together with a magnet, a `.torrent` or a link file | `ntx: --share cannot be combined with a magnet or .torrent argument` |
| `--share` given twice | `ntx: --share given twice` |
| `--share-from` given twice | `ntx: --share-from given twice` |
| `--share-from` without `--share` | `ntx: --share-from requires --share` |
| `--port-map` together with `--no-port-map` | `ntx: --port-map and --no-port-map are mutually exclusive` |
| `--port-map` together with `--proxy` or `--tunnel` | `ntx: --port-map cannot be used with --proxy or --tunnel (inbound traffic would bypass it and the mapping would reveal your address)` |
| argument that is not a magnet, a `.torrent` name, or a readable file with a magnet on its first line | `ntx: '...' is not a magnet link, a .torrent file, or a readable file whose first line is a magnet link` |
| extra positional argument | `ntx: unexpected argument '...'` |

Start-up failures (exit `1`):

| Situation | Message |
|-----------|---------|
| magnet without a valid `xt=urn:btih:` / `urn:btmh:` | `ntx: invalid magnet link (needs xt=urn:btih:... or urn:btmh:...): ...` |
| `.torrent` missing, empty or not valid metainfo | `ntx: cannot load .torrent file (missing, empty or not valid metainfo): ...` |
| `--share` in a build with too few pinned share trackers | `ntx: cannot share: no HTTPS share trackers are pinned in this build` |
| `--share` whose synchronous checks fail (unreadable, not a regular file, empty, bad name, a rejected `--share-from`, no slot, a `--store-dir` that cannot be created or written) | `ntx: cannot share <path>: <reason>` where `<reason>` is the share module's text — `invalid share argument`, `cannot read the file`, `cannot write the .torrent into <store-dir>`, `too many shared files`, `file too large to share`, `this file is already shared` — which the two ways of already existing spell out as `a different .torrent is already at <path>` (a foreign file sits at the `<store-dir>/<name>-<8 hex>.torrent` this share would write) and `this torrent is already shared as <name>` (the same info hash is live in another slot) — `the file changed while sharing`, `invalid file name` |
| a `--share` that fails after it was added — before or after it was ready (CLI mode only — under `--stats-json` the failure is a JSON `share` event instead, and the session keeps running) | `ntx: share failed: <reason>`, same table of reasons, and exit code `1`. One such line per share at most, and only after the `ntx: shared — …` line if the share had already been ready. |
| a ready share whose magnet cannot be written to stdout (ENOSPC, or a pipe whose reader is gone — CLI mode only, SIGPIPE is ignored) | `ntx: cannot write the magnet to stdout errno=<n> — the link was not written`, no `ntx: shared — …` line, and exit code `1`. |

The tests for these cases live in `test/cli_errors.sh` (`make test-cli`).

On every start except `--version`, `ntx` first prints one banner line to stderr: `ntx: build <id> compiled <date> <time>`.

## Status line

Without `--stats-json`, the status of the torrent is written to **stderr** about ten times per second (every 100 ms).

- On a terminal the line is redrawn in place (`\r` + clear line) and cut to the terminal width. The cut
  lands on a **tag boundary** — a tag is either printed whole or not at all, never torn in half — and the
  removed part is marked with ` ..`.
- On a terminal, the tags that tell you a **share is not healthy** (`prv`, `shr`/`shr!`, `enc!`, `pin!N`,
  `map…`/`map6…`, `inN`) are printed directly after the name column, *before* the counters, so a narrow terminal
  gives up `trk…`, `pe…`, `m…`, `dns…`, `utp…` and `punch…` first and never a warning (R17). Without a
  share, and in every non-terminal line, the tags keep the plain order of the table below.
- When stderr is not a terminal, every refresh is a separate line ending in `\n` (about ten lines per second).
- A line is at most 176 characters (`CLI_MAX_LINE`).
- Progress is **verified bytes** (after the SHA-1 or merkle check), not bytes received from the wire.
- With `--verbose`, diagnostics share stderr with the status line.

Examples (real output of the formatter):

```
ubuntu-24.04.iso     META:trk-wait  trk02/18p01 pe00/00/00u00i00   5s
ubuntu-24.04.iso     META:meta      trk08/18p00 pe43/00/08u02i00 m04/15 dnsQ9  18s
ubuntu-24.04.iso      21% [==>       ]  391.0M/1.82G  v8.1M/s^0B/s   3:12  215/934  @dl   trk09/18p00 pe60/05/55u12i03 dnsQ9
ubuntu-24.04.iso     100% [==========]   1.82G/1.82G  up2.54G ^44K/s r1.4 @seed trk09/18p00 pe60/05/55u12i03 dnsQ9
ubuntu-24.04.iso     100% [==========]   1.82G/1.82G  up5.45G ^0B/s  r3.0 @ratio-done trk09/18p00 pe60/05/55u12i03 dnsQ9
ubuntu-24.04.iso     prv shr enc! pin!1 map:40123 in2 100% [==========]   2.00G/2.00G  up2.54G ^44K/s r1.3 @seed trk00/05p00 pe06/00/00u00i00
```

The last line is a `--share` slot: the safety block sits behind the name. Cut to an 80-column terminal it
becomes `ubuntu-24.04.iso     prv shr! enc! pin!1 map!cg in2 100% [==========]` — the counters are gone,
every warning is still there.

Layout of the downloading line: name (first 20 bytes, cut on a UTF-8 character boundary so a multi-byte name never renders as garbage, padded), on a terminal the safety block of a share slot, percentage, 10-cell bar, `verified/total` size, `v<down rate>` and `^<up rate>`, ETA (`--:--` when unknown), `pieces done/total`, `@phase`, then the remaining diagnostic tags below. While waiting for metadata the line is `name META:<phase>` followed by the tags and the uptime in seconds. When the torrent is complete, the rate / ETA / piece-count fields are replaced by `up<total uploaded>`, `^<up rate>` and `r<ratio>` (uploaded / size).

On exit a summary line is printed to stderr (not with `--stats-json`):

```
ntx: complete — <name> (verified N/N, <size>, uploaded <bytes> r<ratio>, phase <phase>)
ntx: stopped — <name> (verified N/M, <have> of <size>, phase <phase>)
ntx: stopped — <name> (metadata not fetched, phase <phase>)
```

### Diagnostic tags

Tags are appended in this order. Counters are capped at 99. The rows from `prv` to `inN` are the **safety
block** of a share slot (which includes `map6:<port>`, printed directly after the aggregate `map:` tag):
on a terminal that block is printed directly after the name column, ahead of the
counter tags above, so a cut to the terminal width drops counters before it drops a warning (R17). The order
inside the block is the order of the table and is the same in both positions; outside a share the block stays
at the end of the list, exactly where the table puts it.

| Tag | Meaning |
|-----|---------|
| `trkUU/TTpPP[dDD]` | `UU` UDP trackers with a completed handshake, `TT` trackers in total, `PP` UDP requests pending; `dDD` trackers given up on (shown only when non-zero). HTTP(S) trackers count in `TT` but never in `UU`. |
| `peAA/HH/OOuUUiII` | Connections to this torrent: `AA` all, `HH` still handshaking, `OO` handshake complete, `UU` peers that have unchoked us (and we are interested), `II` peers interested in us. |
| `mGG/NN` | Metadata pieces received / total (16 KiB each); shown only while the metadata is being fetched. |
| `v2`, `hl` | Metainfo is pure BitTorrent v2 (`v2`) or hybrid v1 + v2 (`hl`). |
| `Lpend` | Pure-v2 torrent still waiting for its piece layers (hash exchange). |
| `dnsXX` | Last DNS-over-HTTPS provider that answered: `Q9` Quad9, `OD` OpenDNS, `CD` Control D, `LD` LibreDNS, `UC` UncensoredDNS, `OB` OpenBLD, `DP` DNSPod. `dns..XX`: a lookup is in flight. `dns!`: every provider failed. `dns!XX`: the pin check failed for provider `XX` (possible man-in-the-middle). |
| `utpN` | `--utp` is on; `N` live uTP connections. Absent without `--utp`. |
| `punchO/F` | BEP 55 holepunch dials started / refused. Absent until the first one. |
| `prv` | The metainfo is private (BEP 27: `private` present and non-zero in the info dictionary). |
| `shr` / `shr!` | This torrent is a `--share`. `shr!` replaces it once the shared file changed on disk and the share was stopped (design §10). |
| `enc!` | Strict message-stream encryption is in force for this torrent: every peer connection must complete MSE/PE, plaintext peers are dropped without fallback. Set for shares. |
| `pin!N` | `N` share tracker hosts whose SPKI pin check failed (possible man-in-the-middle, or the built-in keys are out of date — see [network.md](network.md#share-trackers-and-pinned-keys)). Capped at 99; absent when `N` is 0. |
| `map:<port>` | The **aggregate** mapping of both families is `active` and the gateway handed back external port `<port>` (design §8). The port shown is always the **IPv4** grant — it is non-zero only while the v4 family holds one, so a host reachable over v6 alone reads `map-` here and names its port in `map6:` below. |
| `map!cg` | The gateway mapped a CGNAT-range external address (`100.64.0.0/10`), so inbound connections are unlikely to work. Only the v4 half can produce it. |
| `map-` | Port mapping is on but the aggregate has no usable external port yet: pending, unsupported by the gateway, or active with no port reported. |
| `map6:<port>` | The **IPv6** family alone is `active` and the router forwards `<port>` — always the listen port, since a v6 gateway granting any other port is refused, which is what makes it announceable (design §8, [network.md](network.md#ipv6-r15)). Shown only in that state. `map:`, `map!cg` and `map-` describe the **aggregate** of both families, so `map- map6:6881` is a host reachable over v6 only and `map:40123 map6:6881` one reachable over both; there is no `map6-` or `map6!cg` — a v6 family that is off, pending or refused adds nothing, and NAT-PMP has no IPv6, so `cgnat` can never come from v6. |
| `inN` | Only with `shr`: `N` inbound peers reached the share and completed a strict-encryption handshake. Capped at 99. |
| `@phase` | Current phase (next table). |

### Phases

| Phase | Meaning |
|-------|---------|
| `init` | Nothing known yet (metadata phase, no trackers). |
| `trk` | Metadata phase, tracker requests pending. |
| `trk-wait` | Trackers known, waiting for replies or peers. |
| `connect` | Defined for "connections open, none past the handshake"; the current logic reports `hs` first, so it does not appear in practice. |
| `hs` | Peers connected, handshakes in progress. |
| `meta-wait` | A peer is connected but the metadata size is not known yet. |
| `meta` | Downloading metadata (BEP 9). |
| `verify` | Scanning existing files on disk after a restart. |
| `hash` | Only with `--share`: the shared file is being hashed (design §5.3). The bar and percentage show hashing progress, not a download. |
| `fail` | Only with `--share`: the share failed (the `.torrent` could not be written, the file changed, a read failed — `share` = `2` in JSON). The slot announces nothing and accepts no peers; its `ih` in the JSON stats is `40` zeros. |
| `dl` | Pieces are arriving. |
| `wait` | At least one peer has unchoked us, nothing has arrived yet. |
| `choked` | Peers connected but none lets us download. |
| `stall` | Downloading, but no peers and no trackers. |
| `seed` | Complete, uploading. |
| `ratio-done` | Upload ratio reached 3.0; uploading stopped (see [storage.md](storage.md)). |
| `pause` | Paused through the JSON `pause` command (visible in JSON mode only). |

The numeric torrent states (`state` in the JSON stats) are listed in [json-api.md](json-api.md).
