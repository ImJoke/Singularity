/* chacha20.c — shared ChaCha20 (RFC 8439) for loader (decrypt) and
 * cipher-tool (encrypt). No deps, constant-time ops, fresh key+nonce
 * per blob (R5 decision: XOR disqualified by known-plaintext ELF header).
 *
 * Blob format on the wire:
 *   [32-byte key][12-byte nonce][chacha20 ciphertext]
 * The key+nonce travel with the blob (transport obfuscation against
 * static scanning, not authenticated secrecy — the C2 link itself is
 * the trust boundary; see §12 R5).
 */
#include <stdint.h>
#include <string.h>

#define CHACHA_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define CHACHA_QR(a, b, c, d)          \
    do {                               \
        a += b; d ^= a; d = CHACHA_ROTL(d, 16); \
        c += d; b ^= c; b = CHACHA_ROTL(b, 12); \
        a += b; d ^= a; d = CHACHA_ROTL(d, 8);  \
        c += d; b ^= c; b = CHACHA_ROTL(b, 7);  \
    } while (0)

static void chacha_block(uint32_t out[16], const uint32_t in[16])
{
    uint32_t x[16];
    int i;

    memcpy(x, in, sizeof(x));
    for (i = 0; i < 10; i++) {   /* 20 rounds = 10 double-rounds */
        CHACHA_QR(x[0], x[4], x[8],  x[12]);
        CHACHA_QR(x[1], x[5], x[9],  x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8],  x[13]);
        CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }
    for (i = 0; i < 16; i++)
        out[i] = x[i] + in[i];
}

/* key: 32 bytes, nonce: 12 bytes, counter starts at 0 (or 1 per RFC) */
void chacha20_xor(uint8_t *buf, size_t len,
                  const uint8_t key[32], const uint8_t nonce[12],
                  uint32_t counter)
{
    uint32_t state[16], block[16];
    uint8_t keystream[64];
    size_t off = 0, n;

    state[0] = 0x61707865; state[1] = 0x3320646e;
    state[2] = 0x79622d32; state[3] = 0x6b206574;   /* "expand 32-byte k" */
    for (int i = 0; i < 8; i++)
        state[4 + i] = ((const uint32_t *)key)[i];
    state[12] = counter;
    for (int i = 0; i < 3; i++)
        state[13 + i] = ((const uint32_t *)nonce)[i];

    while (off < len) {
        chacha_block(block, state);
        state[12]++;
        if (state[12] == 0)
            state[13]++;
        n = (len - off < 64) ? (len - off) : 64;
        memcpy(keystream, block, 64);
        for (size_t i = 0; i < n; i++)
            buf[off + i] ^= keystream[i];
        off += n;
    }
}
