#ifndef NTX_HTTPS_PINS_H
#define NTX_HTTPS_PINS_H

#include <stdint.h>

/*
 * HTTPS SPKI pins — SHA-384(leaf SubjectPublicKeyInfo DER), 48 bytes each
 * (CNSA 2.0 digest; retires the SHA-256 pin digest — Task 12).
 * host: exact match or "*.suffix" wildcard. sni: NULL → use host.
 * Match: OR — memcmp(pin, entry->pins[i], 48) == 0 for any i.
 * Definitions of the pool live in ntx_https_pin.c.
 */

#define NTX_HTTPS_PIN_MAX 4

typedef struct {
  const char *host; /* exact or "*.suffix" */
  const char *sni;  /* NULL → host */
  int npins;
  uint8_t pins[NTX_HTTPS_PIN_MAX][48];
} ntx_https_pin_entry;

extern const ntx_https_pin_entry ntx_https_pin_pool[];
extern const int ntx_https_pin_pool_len;

#endif
