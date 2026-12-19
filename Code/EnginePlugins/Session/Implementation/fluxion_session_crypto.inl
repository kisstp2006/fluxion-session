/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* What keeps a session's packets its own: SHA-256 with HMAC and HKDF, the
 * ChaCha20-Poly1305 seal (RFC 8439) and X25519 (RFC 7748), each the library's
 * own. ChaCha20 runs four or eight blocks side by side in the compiler's
 * vectors - SSE, AVX2 or NEON, whichever the target has. */

static FX_ALWAYS_INLINE uint32_t load32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v; /* every target the library builds for is little-endian */
}
static FX_ALWAYS_INLINE uint64_t load64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}
static FX_ALWAYS_INLINE void store32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static FX_ALWAYS_INLINE void store64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static FX_ALWAYS_INLINE void store16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static FX_ALWAYS_INLINE uint16_t load16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

/* Equal or not, in the same time either way. */
static bool same_bytes(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

/* --- SHA-256 ------------------------------------------------------------------ */

typedef struct sha256 {
    uint32_t h[8];
    uint8_t buf[64];
    size_t fill;
    uint64_t total;
} sha256;

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t *h, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = __builtin_bswap32(load32(p + 4 * i));
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = k + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + sha256_k[i] + w[i];
        uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += k;
}

static void sha256_init(sha256 *s) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, iv, sizeof iv);
    s->fill = 0, s->total = 0;
}

static void sha256_update(sha256 *s, const void *data, size_t len) {
    const uint8_t *p = data;
    s->total += len;
    if (s->fill) {
        size_t n = 64 - s->fill < len ? 64 - s->fill : len;
        memcpy(s->buf + s->fill, p, n);
        s->fill += n, p += n, len -= n;
        if (s->fill < 64) return;
        sha256_block(s->h, s->buf);
        s->fill = 0;
    }
    for (; len >= 64; p += 64, len -= 64) sha256_block(s->h, p);
    memcpy(s->buf, p, len);
    s->fill = len;
}

static void sha256_final(sha256 *s, uint8_t out[32]) {
    uint64_t bits = s->total * 8;
    s->buf[s->fill++] = 0x80;
    if (s->fill > 56) {
        memset(s->buf + s->fill, 0, 64 - s->fill);
        sha256_block(s->h, s->buf);
        s->fill = 0;
    }
    memset(s->buf + s->fill, 0, 56 - s->fill);
    store64(s->buf + 56, __builtin_bswap64(bits));
    sha256_block(s->h, s->buf);
    for (int i = 0; i < 8; i++) store32(out + 4 * i, __builtin_bswap32(s->h[i]));
}

/* HMAC-SHA256 of the parts given one after another. */
static void hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len, const void *a, size_t a_len, const void *b, size_t b_len) {
    uint8_t k[64] = {0}, pad[64];
    if (key_len > 64) {
        sha256 s;
        sha256_init(&s);
        sha256_update(&s, key, key_len);
        sha256_final(&s, k);
    } else {
        memcpy(k, key, key_len);
    }
    sha256 s;
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, a, a_len);
    if (b_len) sha256_update(&s, b, b_len);
    uint8_t inner[32];
    sha256_final(&s, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, inner, 32);
    sha256_final(&s, out);
    wipe(k, sizeof k);
    wipe(pad, sizeof pad);
}

/* --- ChaCha20 ----------------------------------------------------------------- */

typedef uint32_t v4u __attribute__((vector_size(16)));
typedef uint32_t v8u __attribute__((vector_size(32)));

#define CHACHA_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define CHACHA_QR(a, b, c, d)                     \
    a += b, d ^= a, d = CHACHA_ROTL(d, 16);       \
    c += d, b ^= c, b = CHACHA_ROTL(b, 12);       \
    a += b, d ^= a, d = CHACHA_ROTL(d, 8);        \
    c += d, b ^= c, b = CHACHA_ROTL(b, 7)

/* The four words of one lane group, four blocks side by side, turned into
 * four rows of one block each. */
static FX_ALWAYS_INLINE void transpose4(v4u *a, v4u *b, v4u *c, v4u *d) {
    v4u t0 = __builtin_shufflevector(*a, *b, 0, 4, 1, 5);
    v4u t1 = __builtin_shufflevector(*c, *d, 0, 4, 1, 5);
    v4u t2 = __builtin_shufflevector(*a, *b, 2, 6, 3, 7);
    v4u t3 = __builtin_shufflevector(*c, *d, 2, 6, 3, 7);
    *a = __builtin_shufflevector(t0, t1, 0, 1, 4, 5);
    *b = __builtin_shufflevector(t0, t1, 2, 3, 6, 7);
    *c = __builtin_shufflevector(t2, t3, 0, 1, 4, 5);
    *d = __builtin_shufflevector(t2, t3, 2, 3, 6, 7);
}

/* `lanes` blocks of keystream from counter, each word of the 16 one vector
 * of a word from each block; written, block after block, to out. */
#define CHACHA_BLOCKS(name, vec, lanes)                                                              \
    static void name(const uint32_t state[16], uint32_t counter, uint8_t *out) {                    \
        vec x[16], s[16];                                                                            \
        for (int i = 0; i < 16; i++) s[i] = (vec){0} + state[i];                                     \
        for (int l = 0; l < lanes; l++) s[12][l] = counter + (uint32_t)l;                            \
        for (int i = 0; i < 16; i++) x[i] = s[i];                                                    \
        for (int r = 0; r < 10; r++) {                                                               \
            CHACHA_QR(x[0], x[4], x[8], x[12]);                                                      \
            CHACHA_QR(x[1], x[5], x[9], x[13]);                                                      \
            CHACHA_QR(x[2], x[6], x[10], x[14]);                                                     \
            CHACHA_QR(x[3], x[7], x[11], x[15]);                                                     \
            CHACHA_QR(x[0], x[5], x[10], x[15]);                                                     \
            CHACHA_QR(x[1], x[6], x[11], x[12]);                                                     \
            CHACHA_QR(x[2], x[7], x[8], x[13]);                                                      \
            CHACHA_QR(x[3], x[4], x[9], x[14]);                                                      \
        }                                                                                            \
        for (int i = 0; i < 16; i++) x[i] += s[i];                                                   \
        for (int h = 0; h < lanes / 4; h++) {                                                        \
            for (int g = 0; g < 4; g++) {                                                            \
                v4u a, b, c, d;                                                                      \
                memcpy(&a, (uint32_t *)&x[4 * g + 0] + 4 * h, 16);                                   \
                memcpy(&b, (uint32_t *)&x[4 * g + 1] + 4 * h, 16);                                   \
                memcpy(&c, (uint32_t *)&x[4 * g + 2] + 4 * h, 16);                                   \
                memcpy(&d, (uint32_t *)&x[4 * g + 3] + 4 * h, 16);                                   \
                transpose4(&a, &b, &c, &d);                                                          \
                memcpy(out + 64 * (4 * h + 0) + 16 * g, &a, 16);                                     \
                memcpy(out + 64 * (4 * h + 1) + 16 * g, &b, 16);                                     \
                memcpy(out + 64 * (4 * h + 2) + 16 * g, &c, 16);                                     \
                memcpy(out + 64 * (4 * h + 3) + 16 * g, &d, 16);                                     \
            }                                                                                        \
        }                                                                                            \
    }

CHACHA_BLOCKS(chacha_x4, v4u, 4)
CHACHA_BLOCKS(chacha_x8, v8u, 8)

static void chacha_state(uint32_t state[16], const uint8_t key[32], uint64_t number) {
    state[0] = 0x61707865, state[1] = 0x3320646e, state[2] = 0x79622d32, state[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) state[4 + i] = load32(key + 4 * i);
    /* The nonce: four zero bytes, then the packet's number. */
    state[13] = 0, state[14] = (uint32_t)number, state[15] = (uint32_t)(number >> 32);
}

static FX_ALWAYS_INLINE void xor_bytes(uint8_t *out, const uint8_t *in, const uint8_t *ks, size_t n) {
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        v4u a, b;
        memcpy(&a, in + i, 16);
        memcpy(&b, ks + i, 16);
        a ^= b;
        memcpy(out + i, &a, 16);
    }
    for (; i < n; i++) out[i] = in[i] ^ ks[i];
}

/* --- Poly1305 ----------------------------------------------------------------- */

/* Three limbs of 44, 44 and 42 bits, products in 128 bits. */
typedef unsigned __int128 u128;

typedef struct poly1305 {
    uint64_t r[3], s[2], h[3], pad[2];
} poly1305;

static void poly_init(poly1305 *p, const uint8_t key[32]) {
    uint64_t t0 = load64(key), t1 = load64(key + 8);
    p->r[0] = t0 & 0xffc0fffffff;
    p->r[1] = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffff;
    p->r[2] = (t1 >> 24) & 0x00ffffffc0f;
    p->s[0] = p->r[1] * (5 << 2), p->s[1] = p->r[2] * (5 << 2);
    p->h[0] = p->h[1] = p->h[2] = 0;
    p->pad[0] = load64(key + 16), p->pad[1] = load64(key + 24);
}

/* Whole 16-byte blocks; a short last one padded with zeros, as the seal pads. */
static void poly_blocks(poly1305 *p, const uint8_t *m, size_t len) {
    const uint64_t mask = 0xfffffffffff;
    uint64_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], s1 = p->s[0], s2 = p->s[1];
    uint64_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2];
    while (len) {
        uint8_t last[16];
        const uint8_t *b = m;
        if (len < 16) {
            memset(last, 0, 16);
            memcpy(last, m, len);
            b = last;
        }
        uint64_t t0 = load64(b), t1 = load64(b + 8);
        h0 += t0 & mask;
        h1 += ((t0 >> 44) | (t1 << 20)) & mask;
        h2 += ((t1 >> 24) & 0x3ffffffffff) | ((uint64_t)1 << 40);
        u128 d0 = (u128)h0 * r0 + (u128)h1 * s2 + (u128)h2 * s1;
        u128 d1 = (u128)h0 * r1 + (u128)h1 * r0 + (u128)h2 * s2;
        u128 d2 = (u128)h0 * r2 + (u128)h1 * r1 + (u128)h2 * r0;
        uint64_t c = (uint64_t)(d0 >> 44);
        h0 = (uint64_t)d0 & mask;
        d1 += c, c = (uint64_t)(d1 >> 44), h1 = (uint64_t)d1 & mask;
        d2 += c, c = (uint64_t)(d2 >> 42), h2 = (uint64_t)d2 & 0x3ffffffffff;
        h0 += c * 5, c = h0 >> 44, h0 &= mask;
        h1 += c;
        if (len < 16) break;
        m += 16, len -= 16;
    }
    p->h[0] = h0, p->h[1] = h1, p->h[2] = h2;
}

static void poly_final(poly1305 *p, uint8_t tag[16]) {
    const uint64_t mask = 0xfffffffffff;
    uint64_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], c;
    c = h1 >> 44, h1 &= mask;
    h2 += c, c = h2 >> 42, h2 &= 0x3ffffffffff;
    h0 += c * 5, c = h0 >> 44, h0 &= mask;
    h1 += c, c = h1 >> 44, h1 &= mask;
    h2 += c, c = h2 >> 42, h2 &= 0x3ffffffffff;
    h0 += c * 5, c = h0 >> 44, h0 &= mask;
    h1 += c;
    /* h - p, kept where it does not borrow. */
    uint64_t g0 = h0 + 5;
    c = g0 >> 44, g0 &= mask;
    uint64_t g1 = h1 + c;
    c = g1 >> 44, g1 &= mask;
    uint64_t g2 = h2 + c - ((uint64_t)1 << 42);
    c = (g2 >> 63) - 1; /* all ones where h >= p */
    h0 = (h0 & ~c) | (g0 & c);
    h1 = (h1 & ~c) | (g1 & c);
    h2 = (h2 & ~c) | (g2 & c);
    uint64_t t0 = p->pad[0], t1 = p->pad[1];
    h0 += t0 & mask, c = h0 >> 44, h0 &= mask;
    h1 += (((t0 >> 44) | (t1 << 20)) & mask) + c, c = h1 >> 44, h1 &= mask;
    h2 += ((t1 >> 24) & 0x3ffffffffff) + c, h2 &= 0x3ffffffffff;
    store64(tag, h0 | (h1 << 44));
    store64(tag + 8, (h1 >> 20) | (h2 << 24));
}

/* --- The seal ----------------------------------------------------------------- */

/* The tag over header and sealed bytes, each padded to 16, then their lengths. */
static void seal_tag(const uint8_t poly_key[32], const uint8_t *header, size_t header_len, const uint8_t *sealed, size_t len, uint8_t tag[16]) {
    poly1305 p;
    poly_init(&p, poly_key);
    if (header_len) poly_blocks(&p, header, header_len);
    if (len) poly_blocks(&p, sealed, len);
    uint8_t lengths[16];
    store64(lengths, header_len);
    store64(lengths + 8, len);
    poly_blocks(&p, lengths, 16);
    poly_final(&p, tag);
}

/* The poly key and the stream over len bytes of in, into out: the first
 * batch's block 0 is the key, its others the stream's start. */
static void chacha_stream(const uint8_t key[32], uint64_t number, const uint8_t *in, uint8_t *out, size_t len, uint8_t poly_key[32]) {
    uint32_t state[16];
    chacha_state(state, key, number);
    _Alignas(32) uint8_t ks[512];
    size_t done = 0;
    uint32_t counter;
    if (len <= 3 * 64) {
        chacha_x4(state, 0, ks);
        counter = 4;
        memcpy(poly_key, ks, 32);
        xor_bytes(out, in, ks + 64, len);
        return;
    }
    chacha_x8(state, 0, ks);
    counter = 8;
    memcpy(poly_key, ks, 32);
    done = len < 7 * 64 ? len : 7 * 64;
    xor_bytes(out, in, ks + 64, done);
    while (len - done >= 512) {
        chacha_x8(state, counter, ks);
        counter += 8;
        xor_bytes(out + done, in + done, ks, 512);
        done += 512;
    }
    if (done < len) {
        size_t rest = len - done;
        if (rest <= 256) chacha_x4(state, counter, ks);
        else chacha_x8(state, counter, ks);
        xor_bytes(out + done, in + done, ks, rest);
    }
    wipe(state, sizeof state);
}

void fx_session_seal(uint8_t *out, const void *message, size_t len, const void *header, size_t header_len, uint64_t number, const uint8_t key[32]) {
    uint8_t poly_key[32];
    chacha_stream(key, number, message, out, len, poly_key);
    seal_tag(poly_key, header, header_len, out, len, out + len);
}

fx_session_error fx_session_open(uint8_t *out, const void *sealed, size_t len, const void *header, size_t header_len, uint64_t number, const uint8_t key[32]) {
    if (len < FX_SESSION_TAG_LENGTH) return FX_SESSION_FORGED;
    len -= FX_SESSION_TAG_LENGTH;
    const uint8_t *in = sealed;
    uint32_t state[16];
    chacha_state(state, key, number);
    /* The tag first, so nothing forged is ever deciphered: the poly key from
     * block 0 alone, and the stream after. */
    _Alignas(32) uint8_t ks[256];
    chacha_x4(state, 0, ks);
    uint8_t tag[16];
    seal_tag(ks, header, header_len, in, len, tag);
    if (!same_bytes(tag, in + len, 16)) return FX_SESSION_FORGED;
    size_t first = len < 3 * 64 ? len : 3 * 64;
    xor_bytes(out, in, ks + 64, first);
    size_t done = first;
    uint32_t counter = 4;
    _Alignas(32) uint8_t big[512];
    while (len - done >= 512) {
        chacha_x8(state, counter, big);
        counter += 8;
        xor_bytes(out + done, in + done, big, 512);
        done += 512;
    }
    if (done < len) {
        size_t rest = len - done;
        if (rest <= 256) chacha_x4(state, counter, big);
        else chacha_x8(state, counter, big);
        xor_bytes(out + done, in + done, big, rest);
    }
    return FX_SESSION_OK;
}

/* --- X25519 ------------------------------------------------------------------- */

/* A field element mod 2^255 - 19: five limbs of 51 bits. */
typedef uint64_t fe[5];
#define FE_MASK 0x7ffffffffffffULL

static FX_ALWAYS_INLINE void fe_add(fe o, const fe a, const fe b) {
    for (int i = 0; i < 5; i++) o[i] = a[i] + b[i];
}
/* a - b, 4p added first so no limb goes below zero. */
static FX_ALWAYS_INLINE void fe_sub(fe o, const fe a, const fe b) {
    o[0] = a[0] + 0x1fffffffffffb4 - b[0];
    o[1] = a[1] + 0x1ffffffffffffc - b[1];
    o[2] = a[2] + 0x1ffffffffffffc - b[2];
    o[3] = a[3] + 0x1ffffffffffffc - b[3];
    o[4] = a[4] + 0x1ffffffffffffc - b[4];
}

static FX_ALWAYS_INLINE void fe_carry(fe o, u128 t0, u128 t1, u128 t2, u128 t3, u128 t4) {
    uint64_t c;
    t1 += (uint64_t)(t0 >> 51), o[0] = (uint64_t)t0 & FE_MASK;
    t2 += (uint64_t)(t1 >> 51), o[1] = (uint64_t)t1 & FE_MASK;
    t3 += (uint64_t)(t2 >> 51), o[2] = (uint64_t)t2 & FE_MASK;
    t4 += (uint64_t)(t3 >> 51), o[3] = (uint64_t)t3 & FE_MASK;
    c = (uint64_t)(t4 >> 51), o[4] = (uint64_t)t4 & FE_MASK;
    o[0] += c * 19;
    o[1] += o[0] >> 51, o[0] &= FE_MASK;
}

static void fe_mul(fe o, const fe a, const fe b) {
    uint64_t b1 = b[1] * 19, b2 = b[2] * 19, b3 = b[3] * 19, b4 = b[4] * 19;
    u128 t0 = (u128)a[0] * b[0] + (u128)a[1] * b4 + (u128)a[2] * b3 + (u128)a[3] * b2 + (u128)a[4] * b1;
    u128 t1 = (u128)a[0] * b[1] + (u128)a[1] * b[0] + (u128)a[2] * b4 + (u128)a[3] * b3 + (u128)a[4] * b2;
    u128 t2 = (u128)a[0] * b[2] + (u128)a[1] * b[1] + (u128)a[2] * b[0] + (u128)a[3] * b4 + (u128)a[4] * b3;
    u128 t3 = (u128)a[0] * b[3] + (u128)a[1] * b[2] + (u128)a[2] * b[1] + (u128)a[3] * b[0] + (u128)a[4] * b4;
    u128 t4 = (u128)a[0] * b[4] + (u128)a[1] * b[3] + (u128)a[2] * b[2] + (u128)a[3] * b[1] + (u128)a[4] * b[0];
    fe_carry(o, t0, t1, t2, t3, t4);
}

static void fe_sq(fe o, const fe a) {
    uint64_t d0 = a[0] * 2, d1 = a[1] * 2, d2 = a[2] * 2 * 19, d4 = a[4] * 19, d3 = a[3] * 19;
    u128 t0 = (u128)a[0] * a[0] + (u128)d4 * d1 + (u128)d2 * a[3];
    u128 t1 = (u128)d0 * a[1] + (u128)d4 * (a[2] * 2) + (u128)d3 * a[3];
    u128 t2 = (u128)d0 * a[2] + (u128)a[1] * a[1] + (u128)d4 * (a[3] * 2);
    u128 t3 = (u128)d0 * a[3] + (u128)d1 * a[2] + (u128)d4 * a[4];
    u128 t4 = (u128)d0 * a[4] + (u128)d1 * a[3] + (u128)a[2] * a[2];
    fe_carry(o, t0, t1, t2, t3, t4);
}

static void fe_sqn(fe o, const fe a, int n) {
    fe_sq(o, a);
    while (--n) fe_sq(o, o);
}

static FX_ALWAYS_INLINE void fe_mul_small(fe o, const fe a, uint64_t k) {
    fe_carry(o, (u128)a[0] * k, (u128)a[1] * k, (u128)a[2] * k, (u128)a[3] * k, (u128)a[4] * k);
}

/* a^(p-2): the inverse. */
static void fe_invert(fe o, const fe z) {
    fe z2, z9, z11, z2_5_0, z2_10_0, z2_20_0, z2_50_0, z2_100_0, t;
    fe_sq(z2, z);
    fe_sqn(t, z2, 2);
    fe_mul(z9, t, z);
    fe_mul(z11, z9, z2);
    fe_sq(t, z11);
    fe_mul(z2_5_0, t, z9);
    fe_sqn(t, z2_5_0, 5);
    fe_mul(z2_10_0, t, z2_5_0);
    fe_sqn(t, z2_10_0, 10);
    fe_mul(z2_20_0, t, z2_10_0);
    fe_sqn(t, z2_20_0, 20);
    fe_mul(t, t, z2_20_0);
    fe_sqn(t, t, 10);
    fe_mul(z2_50_0, t, z2_10_0);
    fe_sqn(t, z2_50_0, 50);
    fe_mul(z2_100_0, t, z2_50_0);
    fe_sqn(t, z2_100_0, 100);
    fe_mul(t, t, z2_100_0);
    fe_sqn(t, t, 50);
    fe_mul(t, t, z2_50_0);
    fe_sqn(t, t, 5);
    fe_mul(o, t, z11);
}

static void fe_from_bytes(fe o, const uint8_t s[32]) {
    uint64_t a = load64(s), b = load64(s + 8), c = load64(s + 16), d = load64(s + 24);
    o[0] = a & FE_MASK;
    o[1] = ((a >> 51) | (b << 13)) & FE_MASK;
    o[2] = ((b >> 38) | (c << 26)) & FE_MASK;
    o[3] = ((c >> 25) | (d << 39)) & FE_MASK;
    o[4] = (d >> 12) & FE_MASK; /* the top bit is not the number's */
}

static void fe_to_bytes(uint8_t s[32], const fe a) {
    uint64_t t[5], c;
    memcpy(t, a, sizeof t);
    for (int pass = 0; pass < 2; pass++) {
        c = t[0] >> 51, t[0] &= FE_MASK, t[1] += c;
        c = t[1] >> 51, t[1] &= FE_MASK, t[2] += c;
        c = t[2] >> 51, t[2] &= FE_MASK, t[3] += c;
        c = t[3] >> 51, t[3] &= FE_MASK, t[4] += c;
        c = t[4] >> 51, t[4] &= FE_MASK, t[0] += c * 19;
    }
    /* t is below 2p: subtract p where it is not below it. */
    c = (t[0] + 19) >> 51;
    c = (t[1] + c) >> 51;
    c = (t[2] + c) >> 51;
    c = (t[3] + c) >> 51;
    c = (t[4] + c) >> 51;
    t[0] += 19 * c;
    c = t[0] >> 51, t[0] &= FE_MASK, t[1] += c;
    c = t[1] >> 51, t[1] &= FE_MASK, t[2] += c;
    c = t[2] >> 51, t[2] &= FE_MASK, t[3] += c;
    c = t[3] >> 51, t[3] &= FE_MASK, t[4] += c;
    t[4] &= FE_MASK;
    store64(s, t[0] | (t[1] << 51));
    store64(s + 8, (t[1] >> 13) | (t[2] << 38));
    store64(s + 16, (t[2] >> 26) | (t[3] << 25));
    store64(s + 24, (t[3] >> 39) | (t[4] << 12));
}

static FX_ALWAYS_INLINE void fe_cswap(fe a, fe b, uint64_t swap) {
    uint64_t m = 0 - swap;
    for (int i = 0; i < 5; i++) {
        uint64_t x = m & (a[i] ^ b[i]);
        a[i] ^= x, b[i] ^= x;
    }
}

/* The Montgomery ladder: the clamped scalar times the point with x-coordinate u. */
static void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t k[32];
    memcpy(k, scalar, 32);
    k[0] &= 248, k[31] &= 127, k[31] |= 64;
    fe x1, x2 = {1}, z2 = {0}, x3, z3 = {1}, a, aa, b, bb, e, c, d, da, cb;
    fe_from_bytes(x1, point);
    memcpy(x3, x1, sizeof x1);
    uint64_t swap = 0;
    for (int t = 254; t >= 0; t--) {
        uint64_t bit = (k[t >> 3] >> (t & 7)) & 1;
        swap ^= bit;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = bit;
        fe_add(a, x2, z2);
        fe_sub(b, x2, z2);
        fe_add(c, x3, z3);
        fe_sub(d, x3, z3);
        fe_sq(aa, a);
        fe_sq(bb, b);
        fe_mul(da, d, a);
        fe_mul(cb, c, b);
        fe_sub(e, aa, bb);
        fe_add(x3, da, cb);
        fe_sq(x3, x3);
        fe_sub(z3, da, cb);
        fe_sq(z3, z3);
        fe_mul(z3, z3, x1);
        fe_mul(x2, aa, bb);
        fe_mul_small(z2, e, 121665);
        fe_add(z2, z2, aa);
        fe_mul(z2, z2, e);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    fe_invert(z2, z2);
    fe_mul(x2, x2, z2);
    fe_to_bytes(out, x2);
    wipe(k, sizeof k);
}

static const uint8_t base_point[32] = {9};

void fx_session_public_key(uint8_t public_key[32], const uint8_t secret_key[32]) {
    x25519(public_key, secret_key, base_point);
}

fx_session_error fx_session_keys_agree(fx_session_keys *out, const uint8_t secret_key[32], const uint8_t own_public[32], const uint8_t other_public[32], bool client, uint64_t protocol, const uint8_t cookie[16]) {
    uint8_t shared[32], zero[32] = {0};
    x25519(shared, secret_key, other_public);
    /* A public key that is no key makes every session's secret the same. */
    if (same_bytes(shared, zero, 32)) return FX_SESSION_BAD_KEY;
    uint8_t salt[8], prk[32];
    store64(salt, protocol);
    hmac_sha256(prk, salt, 8, shared, 32, NULL, 0);
    /* What the keys are drawn for: both public keys, the client's first, and
     * the cookie - one session's keys, no other's. */
    uint8_t context[32 * 2 + 16 + 2];
    memcpy(context, client ? own_public : other_public, 32);
    memcpy(context + 32, client ? other_public : own_public, 32);
    memcpy(context + 64, cookie, 16);
    context[81] = 1; /* HKDF's counter: one block of 32 bytes */
    uint8_t to_server[32], to_client[32];
    context[80] = 'c';
    hmac_sha256(to_server, prk, 32, context, sizeof context, NULL, 0);
    context[80] = 's';
    hmac_sha256(to_client, prk, 32, context, sizeof context, NULL, 0);
    memcpy(out->send, client ? to_server : to_client, 32);
    memcpy(out->receive, client ? to_client : to_server, 32);
    wipe(shared, 32), wipe(prk, 32), wipe(to_server, 32), wipe(to_client, 32);
    return FX_SESSION_OK;
}

/* The cookie the server gives address asking with public_key in period. */
static void make_cookie(uint8_t out[16], const uint8_t secret[32], const fx_session_address *address, const uint8_t public_key[32], uint64_t period) {
    uint8_t message[18 + 32 + 8], mac[32];
    memcpy(message, address->ip, 16);
    store16(message + 16, address->port);
    memcpy(message + 18, public_key, 32);
    store64(message + 50, period);
    hmac_sha256(mac, secret, 32, message, sizeof message, NULL, 0);
    memcpy(out, mac, 16);
}

#define COOKIE_PERIOD_NS 10000000000ULL

static bool cookie_good(const uint8_t secret[32], const fx_session_address *address, const uint8_t public_key[32], uint64_t now, const uint8_t given[16]) {
    uint64_t period = now / COOKIE_PERIOD_NS;
    uint8_t c[16];
    make_cookie(c, secret, address, public_key, period);
    if (same_bytes(c, given, 16)) return true;
    if (!period) return false;
    make_cookie(c, secret, address, public_key, period - 1);
    return same_bytes(c, given, 16);
}
