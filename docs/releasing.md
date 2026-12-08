# Releasing

Releases are made by GitHub Actions
([`.github/workflows/release.yml`](../.github/workflows/release.yml)). The version number comes from git, not from
a file: the workflow passes it to the build (`make ntx NTX_VERSION=1.2.3`), so `ntx --version`, the `.deb` /
`.rpm` and the release all agree. The `NTX_VERSION` default in `src/core/ntx_config.h` is only what a local
build prints.

## How a version is chosen

| Event | Version |
|-------|---------|
| Push to `main` | The highest stable tag `vX.Y.Z` with the patch number plus one (`v0.1.0` first, then `v0.1.1`, ...). Pre-release tags are ignored when counting. |
| Push of a tag `vX.Y.Z` | Exactly that version. Use this to start a new minor or major line: tagging `v0.2.0` makes the next push release `v0.2.1`. |
| Push of a tag `vX.Y.Z-suffix` (for example `v0.1.0-rc1`) | Exactly that version, published as a pre-release. |
| Manual run from the Actions tab | The next patch version is built and tested, and the files are kept as workflow artifacts. Nothing is published. |

Put `[skip release]` in the head commit message of a push to `main` to skip the release (the workflow then does
nothing). Only one release runs at a time. If several pushes arrive while one is running, GitHub keeps only the
newest of the waiting runs, so not every push is guaranteed its own version.

The release notes are the section of `CHANGELOG.md` whose heading starts with the version (`## 0.1.0 - ...`; a
pre-release suffix is ignored when looking it up), followed by an install matrix and the list of commits since the
previous release. Versions without a changelog section get only the commit list.

## What the workflow does

On Ubuntu 22.04 runners, one for x86-64 and one for arm64, it builds, runs `make size`, `make test`,
`make test-cli`, `make test-net`, `make test-ipc` and `make test-tls13`, and only then packages. A third
(x86-64) cross-builds riscv64 and runs `make size-riscv`, `make test-riscv` and `make test-riscv-shell`
under qemu-user. Nothing is published unless all three pass.

Each release contains:

| File | Contents |
|------|----------|
| `ntx-<version>-linux-x86_64`, `ntx-<version>-linux-aarch64` | Stripped glibc binary (Actions) |
| `ntx-<version>-linux-riscv64` | Stripped glibc binary, cross-built (Actions) |
| `ntx_<version>_amd64.deb`, `ntx_<version>_arm64.deb` | Debian/Ubuntu package |
| `ntx_<version>_riscv64.deb` | Debian/Ubuntu package, cross-built (Actions) |
| `ntx-<version>-1.x86_64.rpm`, `ntx-<version>-1.aarch64.rpm` | Fedora / RHEL / openSUSE binary RPM |
| `ntx-<version>-packaging.tar.gz` | Stamped source recipes: Gentoo ebuild, Arch `PKGBUILD`, Alpine `APKBUILD`, Nix flake, RPM `.spec` |
| `ntx-<version>-linux-mipsel` | Static musl soft-float OpenWrt binary (**manual** after Actions; see below) |
| `SHA256SUMS` | Checksums of the release assets |

### Architectures

| Arch | Prebuilt binary / .deb / .rpm | Notes |
|------|-------------------------------|-------|
| x86_64 / amd64 | yes (Actions) | glibc 2.35+ |
| aarch64 / arm64 | yes (Actions) | glibc 2.35+ |
| riscv64 | binary + .deb (Actions, cross + qemu-user) | glibc 2.35+, RV64GC lp64d; no .rpm |
| mipsel | binary only (manual) | OpenWrt `mipsel_24kc`, static musl soft-float |

Gentoo, Arch, Alpine and NixOS install by building from the GitHub **tag** (any Linux arch with `epoll`;
keywords/`arch=` list amd64/arm64 first).

The `.deb` is built by [`packaging/build-deb.sh`](../packaging/build-deb.sh). The `.rpm` by
[`packaging/build-rpm.sh`](../packaging/build-rpm.sh). Recipes are stamped by
[`packaging/stage-recipes.sh`](../packaging/stage-recipes.sh). See [`packaging/README.md`](../packaging/README.md).

## Manual mipsel asset (no Actions runner)

GitHub-hosted runners cannot produce mipsel. After Actions has published `vX.Y.Z`:

```sh
make mips NTX_VERSION=X.Y.Z
cp ntx-mipsel dist/ntx-X.Y.Z-linux-mipsel
gh release upload "vX.Y.Z" dist/ntx-X.Y.Z-linux-mipsel
# refresh SHA256SUMS to include the new line, then re-upload SHA256SUMS --clobber
```

Keep `./ntx-mipsel` out of git (gitignored).

## Release signing (ML-DSA-87)

Every release binary is signed with **ML-DSA-87** (FIPS 204, deterministic —
`rnd = NULL`, so the same key + binary always produce the same 4627-byte
signature; sizes per FIPS 204 Table 2: pk 2592, sk 4896, sig 4627). This is
advisory PP-26-4956 Action 4 / CNSA 2.0 code signing. The tool is
[`tools/ntx_sign.c`](../tools/ntx_sign.c) (`make ntx-sign`); it links only the
KAT-tested in-tree crypto (`src/crypto/ntx_mldsa.c` + `ntx_sha3.c`), libc and
libm.

### Key custody

- One long-lived keypair per release line. The **secret key never goes into
  git** (`ntx-release.key` is gitignored): it is generated once on the release
  box with `./ntx-sign genkey ntx-release.key` (mode 0600, refuses to
  overwrite), copied to the offline signing storage, and the on-disk copy is
  used only by `make sign`.
- The **public key** (`ntx-release.key.pub`) is published with the release and
  is the only thing verifiers need. Replacing it is a trust-anchor rotation —
  announce it, do not swap it silently.
- Losing the sk means old releases can no longer be re-signed; it does not
  break verification of what was already published.

### Procedure

```sh
make ntx NTX_VERSION=X.Y.Z      # build the release binary
make sign                       # ./ntx-sign sign ntx-release.key ./ntx ntx.sig
make verify-sig                 # ./ntx-sign verify ntx-release.key.pub ./ntx ntx.sig
# upload ntx-X.Y.Z-linux-<arch> together with ntx-X.Y.Z-linux-<arch>.sig
```

Every manual asset (mipsel, hand-built packages) is signed the same way before
upload. Users verify with:

```sh
./ntx-sign verify ntx-release.key.pub ntx-X.Y.Z-linux-x86_64 ntx-X.Y.Z-linux-x86_64.sig
```

Exit 0 = valid, 1 = invalid, 2 = usage/IO error. The roundtrip (genkey → sign
→ verify) and tamper detection (flipped binary byte, flipped signature byte →
nonzero) are gated by `test/sign_roundtrip.sh`, run from `make test-cli`.

## Building packages by hand

```sh
make ntx NTX_VERSION=0.2.0
packaging/build-deb.sh 0.2.0 amd64 ./ntx dist
packaging/build-rpm.sh 0.2.0 x86_64 ./ntx dist
packaging/stage-recipes.sh 0.2.0 dist

# riscv64 (needs gcc-riscv64-linux-gnu; NTX_STRIP / NTX_DEB_LIBC_MIN for the cross .deb)
make riscv NTX_VERSION=0.2.0
NTX_STRIP=riscv64-linux-gnu-strip NTX_DEB_LIBC_MIN=2.35 \
  packaging/build-deb.sh 0.2.0 riscv64 ./ntx-riscv64 dist
```
