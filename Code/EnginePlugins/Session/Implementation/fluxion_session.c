/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Fluxion Session's core. The platform's part - randomness and the UDP
 * socket - is in Win/ and Posix/; the sealing in fluxion_session_crypto.inl;
 * the rest is here, the same everywhere. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#define FX_SESSION_IMPLEMENTATION
#include "fluxion_session.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#if FX_PLATFORM_WINDOWS
#include "Win/fluxion_session_win.inl"
#else
#include "Posix/fluxion_session_posix.inl"
#endif
#include "fluxion_session_crypto.inl"

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define NS_PER_S 1000000000ULL
#define NS_PER_MS 1000000ULL

/* Grows a dynamic array to hold `need` items. */
static bool grow(void **items, size_t *cap, size_t need, size_t size) {
    if (need <= *cap) return true;
    size_t n = *cap ? *cap * 2 : 16;
    while (n < need) n *= 2;
    void *p = realloc(*items, n * size);
    if (!p) return false;
    *items = p, *cap = n;
    return true;
}
#define GROW(arr, need) grow((void **)&(arr).items, &(arr).cap, (need), sizeof *(arr).items)

uint32_t fx_session_abi_version(void) {
    return FX_SESSION_ABI_VERSION;
}

const char *fx_session_error_name(fx_session_error error) {
    static const char *const names[] = {"ok", "too large", "queue full", "out of memory", "not connected", "forged", "replayed", "malformed", "bad key", "socket"};
    return (unsigned)error < sizeof names / sizeof *names ? names[error] : "unknown";
}

const char *fx_session_reason_name(fx_session_reason reason) {
    static const char *const names[] = {"unknown", "left", "kicked", "timed out", "server closed", "broken", "full", "refused"};
    return (unsigned)reason < sizeof names / sizeof *names ? names[reason] : "unknown";
}

/* --- Addresses ---------------------------------------------------------------- */

fx_session_address fx_session_address_ip4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) {
    fx_session_address o = {{0}, port};
    o.ip[10] = o.ip[11] = 0xff;
    o.ip[12] = a, o.ip[13] = b, o.ip[14] = c, o.ip[15] = d;
    return o;
}

bool fx_session_address_equal(const fx_session_address *a, const fx_session_address *b) {
    return memcmp(a, b, sizeof *a) == 0;
}

bool fx_session_address_is_ip4(const fx_session_address *a) {
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(a->ip, mapped, 12) == 0;
}

#define SAME(a, b) (memcmp((a), (b), sizeof(fx_session_address)) == 0)

/* --- Randomness for what is not secret: xoshiro256** ------------------------------ */

typedef struct prng {
    uint64_t s[4];
} prng;

static uint64_t splitmix(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void prng_seed(prng *p, uint64_t seed) {
    for (int i = 0; i < 4; i++) p->s[i] = splitmix(&seed);
}

static uint64_t prng_next(prng *p) {
    uint64_t *s = p->s;
    uint64_t x = s[1] * 5;
    uint64_t result = ((x << 7) | (x >> 57)) * 9;
    uint64_t t = s[1] << 17;
    s[2] ^= s[0], s[3] ^= s[1], s[1] ^= s[2], s[0] ^= s[3], s[2] ^= t;
    s[3] = (s[3] << 45) | (s[3] >> 19);
    return result;
}

static float prng_float(prng *p) {
    return (float)(prng_next(p) >> 40) * (1.0f / 16777216.0f);
}

#include "fluxion_session_network.inl"
#include "fluxion_session_connection.inl"
#include "fluxion_session_server.inl"
#include "fluxion_session_client.inl"
#include "fluxion_session_rendezvous.inl"
