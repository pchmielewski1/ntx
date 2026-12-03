# ntx documentation

These documents are versioned together with the code. **The code in `src/` is the source of
truth**: if a document and the code disagree, the document is wrong, and a fix or an issue is
welcome.

| Document | Contents |
|----------|----------|
| [architecture.md](architecture.md) | Goals, data flow, the event loop |
| [cli.md](cli.md) | Command-line options, the status line, session phases |
| [json-api.md](json-api.md) | `--stats-json` NDJSON status stream and stdin control commands |
| [protocol.md](protocol.md) | Peer wire, MSE/PE, magnet links, trackers, DHT, PEX, web seeds, BEP 52 |
| [network.md](network.md) | Sockets and event loop, proxy and tunnel, DoH, TLS 1.3 / 1.2, uTP |
| [storage.md](storage.md) | On-disk layout, verification and resume, seeding, session limits |
| [testing.md](testing.md) | `make` test targets and what each suite covers |
| [fuzzing.md](fuzzing.md) | libFuzzer harnesses and the crypto-change policy |
| [crypto-inventory.md](crypto-inventory.md) | Component × algorithm × role inventory with CNSA 2.0 verdicts and PQC transition actions (advisory action 1) |
| [pqc-audit-nsa-pp-26-4956.md](pqc-audit-nsa-pp-26-4956.md) | Track closure document for NSA CSA advisory PP-26-4956 immediate actions 1–6 |
| [module-map.md](module-map.md) | Every source file under `src/` and its responsibility |
| [releasing.md](releasing.md) | How a release is built and published (binaries, `.deb` / `.rpm`, packaging tarball) |
| [../packaging/README.md](../packaging/README.md) | Distro recipes: Gentoo, Arch, Alpine, Nix, RPM helpers |
| [roadmap.md](roadmap.md) | Ideas and known gaps; nothing there is promised |
| [superpowers/specs/2026-10-28-mipsel-port-design.md](superpowers/specs/2026-10-28-mipsel-port-design.md) | OpenWrt mipsel (`mipsel_24kc`) port design and acceptance gates |
| [superpowers/plans/2026-10-28-mipsel-port.md](superpowers/plans/2026-10-28-mipsel-port.md) | Implementation plan for the mipsel cross build and qemu suite |
| [superpowers/specs/2026-11-07-riscv64-port-design.md](superpowers/specs/2026-11-07-riscv64-port-design.md) | riscv64 (glibc, RV64GC) port design: automated cross build + qemu-user tests in Actions |
| [superpowers/plans/2026-11-07-riscv64-port.md](superpowers/plans/2026-11-07-riscv64-port.md) | Implementation plan for the riscv64 port, split into subagent tasks |
| [superpowers/2026-11-07-riscv64-local-env.md](superpowers/2026-11-07-riscv64-local-env.md) | Local riscv64 build/test environment (apt or Docker) |
| [superpowers/specs/2026-11-08-private-share-design.md](superpowers/specs/2026-11-08-private-share-design.md) | Private file sharing (`--share`): BEP 27, pinned HTTPS trackers, strict MSE, NAT-PMP/PCP |
| [superpowers/plans/2026-11-08-private-share.md](superpowers/plans/2026-11-08-private-share.md) | Implementation plan for private share, split into three parallel subagent streams |

Outside this directory:

- [`../README.md`](../README.md): overview, build, usage, limitations.
- [`../SECURITY.md`](../SECURITY.md): security status, review findings, how to report a vulnerability.
- [`../CHANGELOG.md`](../CHANGELOG.md): release notes.
