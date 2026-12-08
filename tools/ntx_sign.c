/*
 * ntx-sign — ML-DSA-87 (FIPS 204) release signing for the ntx binary.
 * Advisory PP-26-4956 Action 4 / CNSA 2.0 code signing; Task 12.
 *
 *   ntx-sign genkey <keyfile>                 write <keyfile> (sk, 0600)
 *                                             + <keyfile>.pub (pk)
 *   ntx-sign sign <keyfile> <binary> [sig]    deterministic ML-DSA-87 signature
 *                                             (rnd = NULL, FIPS 204 3.6.3);
 *                                             default <sig> = <binary>.sig
 *   ntx-sign verify <pubfile> <binary> <sig>  exit 0 valid / 1 invalid / 2 error
 *
 * Sizes per FIPS 204 Table 2 (pk 2592, sk 4896, sig 4627). The signature is
 * over the raw bytes of <binary>. libc + libm only; the only crypto TUs
 * compiled in are src/crypto/ntx_mldsa.c + ntx_sha3.c (KAT-green, Track A).
 * Key custody and the release procedure: docs/releasing.md.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/crypto/ntx_mldsa.h"

#define SIG_MAX (64u * 1024u * 1024u) /* release binaries are ~0.5 MiB; hard cap guards the malloc */

static int read_exact_fd(int fd, uint8_t *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1; /* short read */
        off += (size_t)r;
    }
    return 0;
}

/* Read a whole file, requiring exactly want bytes (want 0 = any size <= cap). */
static uint8_t *read_file(const char *path, size_t want, size_t cap, size_t *out_len) {
    struct stat st;
    uint8_t *buf;
    size_t n;
    int fd;
    if (stat(path, &st) != 0) {
        fprintf(stderr, "ntx-sign: %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "ntx-sign: %s: not a regular file\n", path);
        return NULL;
    }
    n = (size_t)st.st_size;
    if (want ? n != want : n > cap) {
        fprintf(stderr, "ntx-sign: %s: size %lu, want %s%lu\n", path, (unsigned long)n,
                want ? "exactly " : "at most ", (unsigned long)(want ? want : cap));
        return NULL;
    }
    buf = malloc(n ? n : 1);
    if (!buf) {
        fprintf(stderr, "ntx-sign: out of memory\n");
        return NULL;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read_exact_fd(fd, buf, n) != 0) {
        fprintf(stderr, "ntx-sign: %s: read: %s\n", path, strerror(errno));
        free(buf);
        if (fd >= 0) close(fd);
        return NULL;
    }
    close(fd);
    *out_len = n;
    return buf;
}

/* Write a whole file with the given mode; O_EXCL when excl (custody keys are
 * never silently overwritten). fsync + rename would be nice; the release
 * procedure copies the key off-box, so a plain durable write is enough here. */
static int write_file(const char *path, const uint8_t *buf, size_t n, mode_t mode, int excl) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | (excl ? O_EXCL : 0), mode);
    if (fd < 0) {
        fprintf(stderr, "ntx-sign: %s: %s\n", path, strerror(errno));
        return -1;
    }
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "ntx-sign: %s: write: %s\n", path, strerror(errno));
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) {
        fprintf(stderr, "ntx-sign: %s: fsync: %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    if (close(fd) != 0) {
        fprintf(stderr, "ntx-sign: %s: close: %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

static int cmd_genkey(const char *keyfile) {
    uint8_t seed[32], pk[NTX_MLDSA87_PK], sk[NTX_MLDSA87_SK];
    char pub[4096];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read_exact_fd(fd, seed, sizeof seed) != 0) {
        fprintf(stderr, "ntx-sign: /dev/urandom: %s\n", strerror(errno));
        if (fd >= 0) close(fd);
        return 2;
    }
    close(fd);
    mldsa87_keypair(pk, sk, seed);
    memset(seed, 0, sizeof seed);
    if (write_file(keyfile, sk, sizeof sk, 0600, 1) != 0) return 2;
    if (snprintf(pub, sizeof pub, "%s.pub", keyfile) >= (int)sizeof pub) {
        fprintf(stderr, "ntx-sign: keyfile path too long\n");
        return 2;
    }
    if (write_file(pub, pk, sizeof pk, 0644, 0) != 0) return 2;
    printf("ntx-sign: ML-DSA-87 keypair written: sk=%s (0600) pk=%s\n", keyfile, pub);
    return 0;
}

static int cmd_sign(const char *keyfile, const char *binary, const char *sigfile) {
    uint8_t *sk, *msg, sig[NTX_MLDSA87_SIG];
    size_t sklen = 0, msglen = 0;
    sk = read_file(keyfile, NTX_MLDSA87_SK, 0, &sklen);
    if (!sk) return 2;
    msg = read_file(binary, 0, SIG_MAX, &msglen);
    if (!msg) {
        free(sk);
        return 2;
    }
    /* rnd = NULL -> deterministic (FIPS 204 Algorithm 7 with rnd = 0^32) */
    mldsa87_sign(sk, sig, msg, msglen, NULL);
    free(sk);
    free(msg);
    if (write_file(sigfile, sig, sizeof sig, 0644, 0) != 0) return 2;
    printf("ntx-sign: signed %s (%zu bytes) -> %s (ML-DSA-87, deterministic)\n", binary,
           msglen, sigfile);
    return 0;
}

static int cmd_verify(const char *pubfile, const char *binary, const char *sigfile) {
    uint8_t *pk, *msg, *sig;
    size_t pklen = 0, msglen = 0, siglen = 0;
    int ok;
    pk = read_file(pubfile, NTX_MLDSA87_PK, 0, &pklen);
    if (!pk) return 2;
    msg = read_file(binary, 0, SIG_MAX, &msglen);
    if (!msg) {
        free(pk);
        return 2;
    }
    sig = read_file(sigfile, NTX_MLDSA87_SIG, 0, &siglen);
    if (!sig) {
        free(pk);
        free(msg);
        return 2;
    }
    ok = mldsa87_verify(pk, msg, msglen, sig);
    free(pk);
    free(msg);
    free(sig);
    if (ok != 1) {
        fprintf(stderr, "ntx-sign: INVALID signature for %s\n", binary);
        return 1;
    }
    printf("ntx-sign: OK %s (ML-DSA-87 signature valid)\n", binary);
    return 0;
}

static int usage(void) {
    fprintf(stderr,
            "usage: ntx-sign genkey <keyfile>\n"
            "       ntx-sign sign <keyfile> <binary> [<binary>.sig]\n"
            "       ntx-sign verify <pubfile> <binary> <sigfile>\n");
    return 2;
}

int main(int argc, char **argv) {
    char defsig[4096];
    if (argc == 3 && strcmp(argv[1], "genkey") == 0) return cmd_genkey(argv[2]);
    if (argc == 4 && strcmp(argv[1], "sign") == 0) {
        if (snprintf(defsig, sizeof defsig, "%s.sig", argv[3]) >= (int)sizeof defsig)
            return usage();
        return cmd_sign(argv[2], argv[3], defsig);
    }
    if (argc == 5 && strcmp(argv[1], "sign") == 0) return cmd_sign(argv[2], argv[3], argv[4]);
    if (argc == 5 && strcmp(argv[1], "verify") == 0) return cmd_verify(argv[2], argv[3], argv[4]);
    return usage();
}
