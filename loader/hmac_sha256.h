#ifndef NCH_HMAC_SHA256_H
#define NCH_HMAC_SHA256_H
#include <stdint.h>
#include <stddef.h>

struct sha256_ctx {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t n;
};

struct hmac_ctx {
    struct sha256_ctx in;
    struct sha256_ctx out;
};

void nch_hmac_init(struct hmac_ctx *c, const uint8_t *key, size_t keylen);
void nch_hmac_update(struct hmac_ctx *c, const void *data, size_t len);
void nch_hmac_final(struct hmac_ctx *c, uint8_t out[32]);

#endif
