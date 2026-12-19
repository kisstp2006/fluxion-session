/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* The C API, end to end: sealing against known answers, bits, a connection
 * through loss, a server and its clients over a network in memory and over
 * real UDP sockets, and a rendezvous between NATs. */
#include "fluxion_session.h"
#include "fluxion_test.h"

#include <math.h>
#include <string.h>

#define MS 1000000ull
#define S 1000000000ull
static const uint64_t protocol = 0xF1C50001;

static void hex(uint8_t *out, const char *text) {
    for (size_t i = 0; text[2 * i]; i++) {
        unsigned v;
        sscanf(text + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static uint64_t rng_state = 0x1234567;
static uint64_t rng(void) {
    rng_state ^= rng_state << 13, rng_state ^= rng_state >> 7, rng_state ^= rng_state << 17;
    return rng_state;
}

/* --- Sealing ---------------------------------------------------------------------- */

static void test_x25519(void) {
    /* RFC 7748, 6.1: both public keys. */
    uint8_t want[32];
    uint8_t alice[32], alice_public[32], bob[32], bob_public[32];
    hex(alice, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    hex(want, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    fx_session_public_key(alice_public, alice);
    FX_CHECK(!memcmp(alice_public, want, 32));
    hex(bob, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    hex(want, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    fx_session_public_key(bob_public, bob);
    FX_CHECK(!memcmp(bob_public, want, 32));
}

static void test_keys(void) {
    uint8_t client[32], client_public[32], server[32], server_public[32], cookie[16];
    fx_session_random(client, 32);
    fx_session_random(server, 32);
    fx_session_public_key(client_public, client);
    fx_session_public_key(server_public, server);
    memset(cookie, 7, 16);
    fx_session_keys at_client, at_server, other;
    FX_REQUIRE(fx_session_keys_agree(&at_client, client, client_public, server_public, true, 42, cookie) == FX_SESSION_OK);
    FX_REQUIRE(fx_session_keys_agree(&at_server, server, server_public, client_public, false, 42, cookie) == FX_SESSION_OK);
    FX_CHECK(!memcmp(at_client.send, at_server.receive, 32));
    FX_CHECK(!memcmp(at_client.receive, at_server.send, 32));
    FX_CHECK(memcmp(at_client.send, at_client.receive, 32) != 0);
    /* Another protocol, other keys. */
    FX_REQUIRE(fx_session_keys_agree(&other, client, client_public, server_public, true, 43, cookie) == FX_SESSION_OK);
    FX_CHECK(memcmp(other.send, at_client.send, 32) != 0);
    /* A key that is no key is refused. */
    uint8_t zero[32] = {0};
    FX_CHECK(fx_session_keys_agree(&other, client, client_public, zero, true, 42, cookie) == FX_SESSION_BAD_KEY);
}

static void test_seal(void) {
    /* Tags from a plain reference of RFC 8439, the nonce four zero bytes and
     * the number: across each width the stream is made in. */
    static const struct { size_t len; uint8_t tag[16]; } known[] = {
        {0, {0x3d, 0x83, 0x25, 0x2e, 0x28, 0x8e, 0xa9, 0x16, 0x2b, 0x89, 0x44, 0x2b, 0x0c, 0x7f, 0xcb, 0x0d}},
        {5, {0x21, 0x17, 0x18, 0x72, 0xd7, 0x3e, 0xb3, 0xa6, 0xaa, 0x04, 0xdb, 0x3e, 0xaa, 0xe7, 0x85, 0xf2}},
        {64, {0x39, 0x1a, 0x0e, 0xf1, 0x61, 0xbe, 0xed, 0x73, 0x65, 0x3b, 0xfc, 0x93, 0xc1, 0x94, 0xd7, 0x55}},
        {100, {0x8e, 0xfa, 0x4e, 0x54, 0x3f, 0x5b, 0xf7, 0x4b, 0x75, 0x6a, 0x80, 0x3e, 0xa4, 0xd1, 0x38, 0x36}},
        {191, {0xe9, 0xeb, 0xcc, 0x01, 0xc3, 0xd6, 0xf9, 0x88, 0xe7, 0xe4, 0xa5, 0x56, 0x4d, 0x1e, 0xbf, 0xc3}},
        {192, {0x06, 0xce, 0x76, 0xdb, 0xef, 0xa4, 0x60, 0x82, 0x86, 0x72, 0x32, 0x36, 0x5a, 0x05, 0xf3, 0x8f}},
        {193, {0x0d, 0x6a, 0x51, 0xb0, 0x4f, 0xbb, 0x3a, 0x09, 0xbc, 0x89, 0x22, 0xcd, 0x29, 0xc0, 0x8e, 0x32}},
        {447, {0x8a, 0x67, 0x58, 0x1b, 0xba, 0xd1, 0x50, 0x02, 0x99, 0x4c, 0x4d, 0xe4, 0x25, 0x32, 0x36, 0xae}},
        {448, {0xdd, 0x4f, 0x09, 0x5a, 0xdc, 0x4b, 0x18, 0x4f, 0x3a, 0xfe, 0xb0, 0xcf, 0xb4, 0x84, 0x23, 0xac}},
        {449, {0x9d, 0xe9, 0xbd, 0x3a, 0xbe, 0x63, 0xee, 0x8c, 0x96, 0xd0, 0xaa, 0x1b, 0xf6, 0x88, 0x51, 0x8a}},
        {511, {0xa1, 0xe1, 0xf1, 0x1e, 0x06, 0x8a, 0x69, 0x8f, 0x0b, 0x7b, 0x7f, 0x8d, 0xa6, 0xf2, 0x24, 0x28}},
        {512, {0x95, 0x3d, 0x65, 0x12, 0xbb, 0x7a, 0xec, 0x17, 0x4f, 0x91, 0xef, 0x80, 0x43, 0xdd, 0x52, 0x0d}},
        {513, {0x1e, 0x43, 0xc7, 0xab, 0xd1, 0x73, 0x68, 0xc2, 0x30, 0x8e, 0xce, 0x25, 0x4c, 0x85, 0xa5, 0xe6}},
        {1000, {0x00, 0xac, 0xce, 0x1e, 0xdf, 0x9d, 0xa2, 0x56, 0xac, 0x2a, 0x17, 0x44, 0x4c, 0xe4, 0x35, 0x86}},
        {1175, {0x00, 0x89, 0xa6, 0xc1, 0x85, 0xb1, 0xe4, 0x25, 0x66, 0x1a, 0x80, 0x6f, 0xf2, 0x65, 0x50, 0xa3}},
    };
    uint8_t key[32], message[1200], sealed[1216], opened[1200];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    for (size_t k = 0; k < sizeof known / sizeof *known; k++) {
        size_t n = known[k].len;
        for (size_t i = 0; i < n; i++) message[i] = (uint8_t)(i * 7 + 3);
        fx_session_seal(sealed, message, n, "head", 4, 0x0102030405060708ull, key);
        FX_CHECK(!memcmp(sealed + n, known[k].tag, 16));
        FX_CHECK(fx_session_open(opened, sealed, n + 16, "head", 4, 0x0102030405060708ull, key) == FX_SESSION_OK);
        FX_CHECK(!memcmp(opened, message, n));
    }
    /* Opened only as it was sealed. */
    memset(key, 3, 32);
    fx_session_seal(sealed, "hello", 5, "hdr", 3, 9, key);
    FX_CHECK(fx_session_open(opened, sealed, 21, "hdr", 3, 9, key) == FX_SESSION_OK && !memcmp(opened, "hello", 5));
    FX_CHECK(fx_session_open(opened, sealed, 21, "hdr", 3, 10, key) == FX_SESSION_FORGED);
    FX_CHECK(fx_session_open(opened, sealed, 21, "hdX", 3, 9, key) == FX_SESSION_FORGED);
    sealed[0] ^= 1;
    FX_CHECK(fx_session_open(opened, sealed, 21, "hdr", 3, 9, key) == FX_SESSION_FORGED);
    FX_CHECK(fx_session_open(opened, sealed, 3, "hdr", 3, 9, key) == FX_SESSION_FORGED);
}

/* --- Bits ----------------------------------------------------------------------- */

static void test_bits(void) {
    uint8_t buffer[64];
    fx_session_bits w = fx_session_bits_writer(buffer, sizeof buffer);
    fx_session_bits_write(&w, 5, 3);
    fx_session_bits_write_bool(&w, true);
    fx_session_bits_write(&w, 0xdeadbeef, 32);
    fx_session_bits_write(&w, UINT64_MAX, 64);
    fx_session_bits_write_varint(&w, 300);
    fx_session_bits_write_varint(&w, 0);
    fx_session_bits_write_angle(&w, 3.14159265f / 2);
    fx_session_bits_write_quantized(&w, 12.34f, -100, 100, 1.0f / 16);
    fx_session_bits_write_bytes(&w, "hello", 5);
    FX_REQUIRE(!w.failed);

    fx_session_bits r = fx_session_bits_reader(buffer, fx_session_bits_used(&w));
    FX_CHECK(fx_session_bits_read(&r, 3) == 5);
    FX_CHECK(fx_session_bits_read_bool(&r));
    FX_CHECK(fx_session_bits_read(&r, 32) == 0xdeadbeef);
    FX_CHECK(fx_session_bits_read(&r, 64) == UINT64_MAX);
    FX_CHECK(fx_session_bits_read_varint(&r) == 300);
    FX_CHECK(fx_session_bits_read_varint(&r) == 0);
    FX_CHECK(fabsf(fx_session_bits_read_angle(&r) - 3.14159265f / 2) < 1e-4f);
    FX_CHECK(fabsf(fx_session_bits_read_quantized(&r, -100, 100, 1.0f / 16) - 12.34f) < 1.0f / 32);
    char out[16];
    FX_CHECK(fx_session_bits_read_bytes(&r, out, sizeof out, 16) == 5 && !memcmp(out, "hello", 5));
    FX_CHECK(!r.failed && fx_session_bits_done(&r));
    fx_session_bits_read(&r, 16);
    FX_CHECK(r.failed);

    uint8_t small[1];
    fx_session_bits tight = fx_session_bits_writer(small, 1);
    fx_session_bits_write(&tight, 1, 8);
    FX_CHECK(!tight.failed);
    fx_session_bits_write(&tight, 1, 1);
    FX_CHECK(tight.failed);

    /* A length longer than allowed is refused, not copied. */
    w = fx_session_bits_writer(buffer, sizeof buffer);
    fx_session_bits_write_bytes(&w, "a long enough text", 18);
    r = fx_session_bits_reader(buffer, fx_session_bits_used(&w));
    FX_CHECK(fx_session_bits_read_bytes(&r, out, sizeof out, 4) == 0 && r.failed);

    /* Every width at every offset, against a slow bit-at-a-time writer. */
    uint8_t fast[2600], slow[2600];
    memset(slow, 0, sizeof slow);
    w = fx_session_bits_writer(fast, sizeof fast);
    size_t at = 0;
    uint64_t values[300];
    unsigned widths[300];
    for (int i = 0; i < 300; i++) {
        widths[i] = (unsigned)(rng() % 65);
        values[i] = rng() & (widths[i] == 64 ? UINT64_MAX : ((1ull << widths[i]) - 1));
        fx_session_bits_write(&w, values[i], widths[i]);
        for (unsigned b = 0; b < widths[i]; b++, at++) {
            if ((values[i] >> b) & 1) slow[at / 8] |= (uint8_t)(1u << (at % 8));
        }
    }
    FX_CHECK(!w.failed && w.at == at && !memcmp(fast, slow, (at + 7) / 8));
    r = fx_session_bits_reader(fast, (at + 7) / 8);
    bool same = true;
    for (int i = 0; i < 300; i++) same &= fx_session_bits_read(&r, widths[i]) == values[i];
    FX_CHECK(same && !r.failed);
}

/* --- A connection ---------------------------------------------------------------- */

typedef struct pair {
    fx_session_network *network;
    fx_session_endpoint *ea, *eb;
    fx_session_address aa, ab;
    fx_session_connection *a, *b;
} pair;

static void pair_init(pair *p, fx_session_network_conditions conditions, uint64_t seed, const fx_session_connection_config *config) {
    p->network = fx_session_network_create(&conditions, seed);
    p->ea = fx_session_network_endpoint(p->network, 1);
    p->eb = fx_session_network_endpoint(p->network, 2);
    p->aa = fx_session_endpoint_address(p->ea);
    p->ab = fx_session_endpoint_address(p->eb);
    fx_session_keys ka, kb;
    memset(ka.send, 1, 32), memset(ka.receive, 2, 32);
    memset(kb.send, 2, 32), memset(kb.receive, 1, 32);
    p->a = fx_session_connection_create(config, 7, &ka, 0);
    p->b = fx_session_connection_create(config, 7, &kb, 0);
}

static void pair_free(pair *p) {
    fx_session_connection_destroy(p->a);
    fx_session_connection_destroy(p->b);
    fx_session_network_destroy(p->network);
}

static void pair_tick(pair *p, uint64_t step) {
    uint64_t now = fx_session_network_now(p->network) + step;
    fx_session_network_set_now(p->network, now);
    fx_session_connection_flush(p->a, now, fx_session_endpoint_transport(p->ea), &p->ab);
    fx_session_connection_flush(p->b, now, fx_session_endpoint_transport(p->eb), &p->aa);
    uint8_t buffer[FX_SESSION_MAX_DATAGRAM];
    fx_session_address from;
    int n;
    fx_session_transport tb = fx_session_endpoint_transport(p->eb), ta = fx_session_endpoint_transport(p->ea);
    while ((n = tb.receive(tb.self, &from, buffer, sizeof buffer)) >= 0) fx_session_connection_receive(p->b, now, buffer, (size_t)n);
    while ((n = ta.receive(ta.self, &from, buffer, sizeof buffer)) >= 0) fx_session_connection_receive(p->a, now, buffer, (size_t)n);
}

static void test_reliable(void) {
    pair p;
    pair_init(&p, (fx_session_network_conditions){30 * MS, 40 * MS, 0.25f, 0.1f}, 5, NULL);
    static uint8_t big[5000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7);
    uint32_t sent = 0, got = 0;
    bool got_big = false, in_order = true;
    for (int tick = 0; tick < 2000 && (got < 300 || !got_big); tick++) {
        if (sent < 300) {
            FX_CHECK(fx_session_connection_send(p.a, FX_SESSION_RELIABLE, &sent, 4) == FX_SESSION_OK);
            sent++;
            if (sent == 150) FX_CHECK(fx_session_connection_send(p.a, FX_SESSION_RELIABLE, big, sizeof big) == FX_SESSION_OK);
        }
        pair_tick(&p, 16 * MS);
        fx_session_message m;
        while (fx_session_connection_next(p.b, &m)) {
            in_order &= m.channel == FX_SESSION_RELIABLE;
            if (m.len == sizeof big) {
                in_order &= got == 150 && !memcmp(m.data, big, sizeof big);
                got_big = true;
                continue;
            }
            uint32_t v;
            memcpy(&v, m.data, 4);
            in_order &= v == got;
            got++;
        }
    }
    FX_CHECK(got == 300 && got_big && in_order);
    uint64_t lost;
    fx_session_network_counts(p.network, NULL, &lost, NULL);
    FX_CHECK(lost > 0);
    /* What is acknowledged is let go. */
    for (int i = 0; i < 100; i++) pair_tick(&p, 16 * MS);
    fx_session_stats stats;
    fx_session_connection_stats(p.a, &stats);
    FX_CHECK(stats.queued == 0);
    FX_CHECK(stats.rtt_ns > 30.0 * MS && stats.rtt_ns < 200.0 * MS);
    pair_free(&p);
}

static void test_sequenced(void) {
    pair p;
    pair_init(&p, (fx_session_network_conditions){10 * MS, 50 * MS, 0, 0}, 9, NULL);
    int newest = -1, count = 0;
    bool ordered = true;
    for (int i = 0; i < 200; i++) {
        uint8_t v = (uint8_t)i;
        fx_session_connection_send(p.a, FX_SESSION_SEQUENCED, &v, 1);
        pair_tick(&p, 5 * MS);
        fx_session_message m;
        while (fx_session_connection_next(p.b, &m)) {
            ordered &= m.data[0] > newest;
            newest = m.data[0];
            count++;
        }
    }
    /* Jitter made some come late, and they were let go. */
    FX_CHECK(ordered && count > 20 && count < 200);
    pair_free(&p);
}

static void test_replay(void) {
    pair p;
    pair_init(&p, (fx_session_network_conditions){0}, 1, NULL);
    fx_session_connection_send(p.a, FX_SESSION_UNRELIABLE, "fire", 4);
    fx_session_connection_flush(p.a, 1, fx_session_endpoint_transport(p.ea), &p.ab);
    uint8_t d[FX_SESSION_MAX_DATAGRAM], copy[FX_SESSION_MAX_DATAGRAM];
    fx_session_address from;
    fx_session_transport tb = fx_session_endpoint_transport(p.eb);
    int n = tb.receive(tb.self, &from, d, sizeof d);
    FX_REQUIRE(n > 0);
    memcpy(copy, d, (size_t)n);
    FX_CHECK(fx_session_connection_receive(p.b, 1, d, (size_t)n) == FX_SESSION_OK);
    fx_session_message m;
    FX_CHECK(fx_session_connection_next(p.b, &m) && m.len == 4 && !memcmp(m.data, "fire", 4));
    FX_CHECK(fx_session_connection_receive(p.b, 2, copy, (size_t)n) == FX_SESSION_REPLAYED);
    copy[12] ^= 0x40;
    uint64_t ninety_nine = 99;
    memcpy(copy + 1, &ninety_nine, 8);
    FX_CHECK(fx_session_connection_receive(p.b, 2, copy, (size_t)n) == FX_SESSION_FORGED);
    FX_CHECK(!fx_session_connection_next(p.b, &m));
    fx_session_stats stats;
    fx_session_connection_stats(p.b, &stats);
    FX_CHECK(stats.refused_packets == 2);
    pair_free(&p);
}

static void test_budget(void) {
    fx_session_connection_config config = fx_session_connection_config_default();
    config.rate = 20 * 1024;
    pair p;
    pair_init(&p, (fx_session_network_conditions){0}, 1, &config);
    uint8_t payload[1000];
    memset(payload, 1, sizeof payload);
    for (int i = 0; i < 100; i++) fx_session_connection_send(p.a, FX_SESSION_UNRELIABLE, payload, sizeof payload);
    for (int i = 0; i < 40; i++) fx_session_connection_send(p.a, FX_SESSION_RELIABLE, payload, sizeof payload);
    pair_tick(&p, 1);
    fx_session_stats stats;
    fx_session_connection_stats(p.a, &stats);
    FX_CHECK(stats.dropped_messages > 50);
    FX_CHECK(stats.sent_bytes < 10 * 1024);
    int got = 0;
    for (int i = 0; i < 400; i++) {
        pair_tick(&p, 10 * MS);
        fx_session_message m;
        while (fx_session_connection_next(p.b, &m)) got += m.channel == FX_SESSION_RELIABLE;
    }
    FX_CHECK(got == 40);
    pair_free(&p);
}

static void test_limits(void) {
    fx_session_connection_config config = fx_session_connection_config_default();
    config.max_message = 4096, config.max_queued = 8192;
    pair p;
    pair_init(&p, (fx_session_network_conditions){0}, 1, &config);
    static uint8_t huge[5000];
    FX_CHECK(fx_session_connection_send(p.a, FX_SESSION_UNRELIABLE, huge, FX_SESSION_MAX_PIECE + 1) == FX_SESSION_TOO_LARGE);
    FX_CHECK(fx_session_connection_send(p.a, FX_SESSION_RELIABLE, huge, 5000) == FX_SESSION_TOO_LARGE);
    FX_CHECK(fx_session_connection_send(p.a, FX_SESSION_RELIABLE, huge, 4000) == FX_SESSION_OK);
    FX_CHECK(fx_session_connection_send(p.a, FX_SESSION_RELIABLE, huge, 4000) == FX_SESSION_OK);
    FX_CHECK(fx_session_connection_send(p.a, FX_SESSION_RELIABLE, huge, 4000) == FX_SESSION_QUEUE_FULL);
    pair_free(&p);
}

static void test_timeout(void) {
    fx_session_connection_config config = fx_session_connection_config_default();
    config.timeout_ns = S;
    pair p;
    pair_init(&p, (fx_session_network_conditions){0}, 1, &config);
    pair_tick(&p, 10);
    FX_CHECK(!fx_session_connection_timed_out(p.b, 500 * MS));
    FX_CHECK(fx_session_connection_timed_out(p.b, 2 * S));
    fx_session_connection_say_gone(p.a, 20, fx_session_endpoint_transport(p.ea), &p.ab, FX_SESSION_SERVER_CLOSED);
    pair_tick(&p, 10);
    FX_CHECK(fx_session_connection_said_gone(p.b) == FX_SESSION_SERVER_CLOSED);
    pair_free(&p);
}

/* --- A server and its clients ------------------------------------------------------ */

typedef struct world {
    fx_session_network *network;
    fx_session_endpoint *server_end, *ends[4];
    fx_session_address server_address;
    fx_session_server *server;
    fx_session_client *clients[4];
} world;

static void world_init(world *w, fx_session_network_conditions conditions, const fx_session_server_config *config, const fx_session_client_config *client_config) {
    w->network = fx_session_network_create(&conditions, 11);
    w->server_end = fx_session_network_endpoint(w->network, 27015);
    w->server_address = fx_session_endpoint_address(w->server_end);
    w->server = fx_session_server_create(fx_session_endpoint_transport(w->server_end), config);
    FX_REQUIRE(w->server);
    for (int i = 0; i < 4; i++) {
        w->ends[i] = fx_session_network_endpoint(w->network, (uint16_t)(40000 + i));
        w->clients[i] = fx_session_client_create(fx_session_endpoint_transport(w->ends[i]), client_config);
    }
}

static void world_free(world *w) {
    for (int i = 0; i < 4; i++) fx_session_client_destroy(w->clients[i]);
    fx_session_server_destroy(w->server);
    fx_session_network_destroy(w->network);
}

static uint64_t world_tick(world *w, uint64_t step) {
    uint64_t now = fx_session_network_now(w->network) + step;
    fx_session_network_set_now(w->network, now);
    fx_session_server_update(w->server, now);
    for (int i = 0; i < 4; i++) fx_session_client_update(w->clients[i], now);
    return now;
}

static void world_connect(world *w, int i, const char *hello) {
    FX_CHECK(fx_session_client_connect(w->clients[i], fx_session_network_now(w->network), &w->server_address, hello, strlen(hello)) == FX_SESSION_OK);
}

static void drain_server(world *w) {
    fx_session_event e;
    while (fx_session_server_next(w->server, &e)) {}
}

static void test_join(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    fx_session_client_config_default(&cc, protocol);
    world w;
    world_init(&w, (fx_session_network_conditions){20 * MS, 10 * MS, 0.1f, 0}, &sc, &cc);
    world_connect(&w, 0, "alice");
    world_connect(&w, 1, "bob");
    char hellos[2][8] = {"", ""};
    int joined = 0, server_got = 0, client_got[2] = {0, 0};
    bool ok = true;
    for (int t = 0; t < 300; t++) {
        world_tick(&w, 16 * MS);
        fx_session_event e;
        while (fx_session_server_next(w.server, &e)) {
            if (e.kind == FX_SESSION_CONNECTED) {
                if (e.client < 2 && e.len < 8) memcpy(hellos[e.client], e.data, e.len), hellos[e.client][e.len] = 0;
                joined++;
                FX_CHECK(fx_session_server_send(w.server, e.client, FX_SESSION_RELIABLE, "welcome", 7) == FX_SESSION_OK);
            } else if (e.kind == FX_SESSION_MESSAGE) {
                ok &= e.len == 2 && !memcmp(e.data, "hi", 2);
                server_got++;
            } else {
                ok = false;
            }
        }
        for (int i = 0; i < 2; i++) {
            while (fx_session_client_next(w.clients[i], &e)) {
                if (e.kind == FX_SESSION_CONNECTED) FX_CHECK(fx_session_client_send(w.clients[i], FX_SESSION_RELIABLE, "hi", 2) == FX_SESSION_OK);
                else if (e.kind == FX_SESSION_MESSAGE) ok &= e.len == 7 && !memcmp(e.data, "welcome", 7), client_got[i]++;
                else ok = false;
            }
        }
    }
    FX_CHECK(ok);
    FX_CHECK(joined == 2 && server_got == 2 && client_got[0] == 1 && client_got[1] == 1);
    FX_CHECK(!strcmp(hellos[fx_session_client_slot(w.clients[0])], "alice"));
    FX_CHECK(!strcmp(hellos[fx_session_client_slot(w.clients[1])], "bob"));
    FX_CHECK(fx_session_server_clients(w.server) == 2);
    world_free(&w);
}

static void test_full(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    sc.max_clients = 1;
    fx_session_client_config_default(&cc, protocol);
    world w;
    world_init(&w, (fx_session_network_conditions){5 * MS, 0, 0, 0}, &sc, &cc);
    world_connect(&w, 0, "first");
    for (int t = 0; t < 20; t++) world_tick(&w, 16 * MS);
    FX_CHECK(fx_session_client_get_state(w.clients[0]) == FX_SESSION_CLIENT_CONNECTED);
    world_connect(&w, 1, "second");
    int refused = 0;
    fx_session_event e;
    for (int t = 0; t < 20; t++) {
        world_tick(&w, 16 * MS);
        while (fx_session_client_next(w.clients[1], &e)) {
            if (e.kind == FX_SESSION_DISCONNECTED) refused = e.reason;
        }
    }
    FX_CHECK(refused == FX_SESSION_FULL);
    /* The first goes; the server is told, and the second gets in. */
    fx_session_client_disconnect(w.clients[0], fx_session_network_now(w.network));
    int gone = 0;
    for (int t = 0; t < 10; t++) {
        world_tick(&w, 16 * MS);
        while (fx_session_server_next(w.server, &e)) {
            if (e.kind == FX_SESSION_DISCONNECTED) gone = e.reason;
        }
    }
    FX_CHECK(gone == FX_SESSION_LEFT);
    world_connect(&w, 1, "second");
    for (int t = 0; t < 20; t++) world_tick(&w, 16 * MS);
    FX_CHECK(fx_session_client_get_state(w.clients[1]) == FX_SESSION_CLIENT_CONNECTED);
    world_free(&w);
}

static void test_kick_and_timeout(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    fx_session_client_config_default(&cc, protocol);
    sc.connection.timeout_ns = cc.connection.timeout_ns = 2 * S;
    world w;
    world_init(&w, (fx_session_network_conditions){5 * MS, 0, 0, 0}, &sc, &cc);
    world_connect(&w, 0, "");
    world_connect(&w, 1, "");
    for (int t = 0; t < 20; t++) world_tick(&w, 16 * MS);
    fx_session_server_kick(w.server, fx_session_network_now(w.network), fx_session_client_slot(w.clients[0]));
    bool kicked = false;
    fx_session_event e;
    for (int t = 0; t < 10; t++) {
        world_tick(&w, 16 * MS);
        while (fx_session_client_next(w.clients[0], &e)) {
            if (e.kind == FX_SESSION_DISCONNECTED) kicked = e.reason == FX_SESSION_KICKED;
        }
    }
    FX_CHECK(kicked);
    drain_server(&w);
    /* Client 1 falls silent: its datagrams lost from now on. */
    fx_session_network_set_conditions(w.network, &(fx_session_network_conditions){5 * MS, 0, 1, 0});
    bool timed_out = false;
    for (int t = 0; t < 200; t++) {
        world_tick(&w, 16 * MS);
        while (fx_session_server_next(w.server, &e)) {
            if (e.kind == FX_SESSION_DISCONNECTED) timed_out = e.reason == FX_SESSION_TIMED_OUT;
        }
    }
    FX_CHECK(timed_out);
    FX_CHECK(fx_session_client_get_state(w.clients[1]) == FX_SESSION_CLIENT_DISCONNECTED);
    world_free(&w);
}

static void test_server_key(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    fx_session_client_config_default(&cc, protocol);
    uint8_t wrong[32];
    memset(wrong, 9, 32);
    cc.server_key = wrong;
    cc.join_timeout_ns = S;
    world w;
    world_init(&w, (fx_session_network_conditions){0}, &sc, &cc);
    world_connect(&w, 0, "");
    for (int t = 0; t < 100; t++) world_tick(&w, 16 * MS);
    FX_CHECK(fx_session_client_get_state(w.clients[0]) == FX_SESSION_CLIENT_DISCONNECTED);
    FX_CHECK(fx_session_server_clients(w.server) == 0);
    /* With the right key, it is. */
    uint8_t right[32];
    fx_session_server_public_key(w.server, right);
    fx_session_client_set_server_key(w.clients[0], right);
    world_connect(&w, 0, "");
    for (int t = 0; t < 10; t++) world_tick(&w, 16 * MS);
    FX_CHECK(fx_session_client_get_state(w.clients[0]) == FX_SESSION_CLIENT_CONNECTED);
    world_free(&w);
}

static void test_forged(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    fx_session_client_config_default(&cc, protocol);
    world w;
    world_init(&w, (fx_session_network_conditions){0}, &sc, &cc);
    fx_session_transport attacker = fx_session_endpoint_transport(fx_session_network_endpoint(w.network, 50000));
    uint8_t buffer[2048];
    fx_session_address from;
    /* Another game's request, and one not padded: no challenge comes back. */
    uint8_t request[256] = {1};
    uint64_t other = protocol + 1;
    memcpy(request + 1, &other, 8);
    attacker.send(attacker.self, &w.server_address, request, sizeof request);
    memcpy(request + 1, &protocol, 8);
    attacker.send(attacker.self, &w.server_address, request, 100);
    world_tick(&w, MS);
    world_tick(&w, MS);
    FX_CHECK(attacker.receive(attacker.self, &from, buffer, sizeof buffer) < 0);
    /* A response with a made-up cookie: no slot, no answer. */
    uint8_t response[57 + 16] = {3};
    memcpy(response + 1, &protocol, 8);
    response[9] = 9;
    attacker.send(attacker.self, &w.server_address, response, sizeof response);
    /* A data packet from an address with no slot. */
    uint8_t data[64] = {5};
    attacker.send(attacker.self, &w.server_address, data, sizeof data);
    world_tick(&w, MS);
    world_tick(&w, MS);
    FX_CHECK(attacker.receive(attacker.self, &from, buffer, sizeof buffer) < 0);
    FX_CHECK(fx_session_server_clients(w.server) == 0);
    FX_CHECK(fx_session_server_refused(w.server) >= 4);
    /* A challenge is smaller than the request that asked it. */
    attacker.send(attacker.self, &w.server_address, request, sizeof request);
    world_tick(&w, MS);
    world_tick(&w, MS);
    int n = attacker.receive(attacker.self, &from, buffer, sizeof buffer);
    FX_CHECK(n > 0 && n < (int)sizeof request);
    world_free(&w);
}

static void test_handshake_cap(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    sc.max_handshakes_per_second = 2, sc.max_clients = 4;
    fx_session_client_config_default(&cc, protocol);
    world w;
    world_init(&w, (fx_session_network_conditions){0}, &sc, &cc);
    for (int i = 0; i < 4; i++) world_connect(&w, i, "");
    world_tick(&w, MS);
    world_tick(&w, MS);
    world_tick(&w, MS);
    FX_CHECK(fx_session_server_clients(w.server) == 2);
    /* A second later the budget is back, and the rest get in. */
    for (int t = 0; t < 80; t++) world_tick(&w, 16 * MS);
    FX_CHECK(fx_session_server_clients(w.server) == 4);
    world_free(&w);
}

static void test_lan(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    sc.max_clients = 10, sc.name = "Fluxion CS2", sc.info = "de_dust2";
    fx_session_client_config_default(&cc, protocol);
    world w;
    world_init(&w, (fx_session_network_conditions){2 * MS, 0, 0, 0}, &sc, &cc);
    world_connect(&w, 0, "");
    for (int t = 0; t < 10; t++) world_tick(&w, 16 * MS);
    fx_session_browser *b = fx_session_browser_create(fx_session_endpoint_transport(fx_session_network_endpoint(w.network, 50001)), protocol);
    fx_session_browser_search(b, fx_session_network_now(w.network), &w.server_address);
    for (int t = 0; t < 3; t++) {
        uint64_t now = world_tick(&w, 2 * MS);
        fx_session_browser_update(b, now);
    }
    FX_REQUIRE(fx_session_browser_count(b) == 1);
    const fx_session_found *f = fx_session_browser_found(b, 0);
    FX_CHECK(!strcmp(f->name, "Fluxion CS2") && !strcmp(f->info, "de_dust2"));
    FX_CHECK(f->players == 1 && f->most == 10);
    FX_CHECK(f->ping_ns == 4 * MS);
    fx_session_browser_destroy(b);
    world_free(&w);
}

static void test_close(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    fx_session_client_config_default(&cc, protocol);
    world w;
    world_init(&w, (fx_session_network_conditions){5 * MS, 0, 0, 0}, &sc, &cc);
    world_connect(&w, 0, "");
    for (int t = 0; t < 10; t++) world_tick(&w, 16 * MS);
    fx_session_server_close(w.server, fx_session_network_now(w.network));
    int reason = 0;
    fx_session_event e;
    for (int t = 0; t < 5; t++) {
        world_tick(&w, 16 * MS);
        while (fx_session_client_next(w.clients[0], &e)) {
            if (e.kind == FX_SESSION_DISCONNECTED) reason = e.reason;
        }
    }
    FX_CHECK(reason == FX_SESSION_SERVER_CLOSED);
    world_free(&w);
}

static void test_udp(void) {
    fx_session_address loopback = fx_session_address_ip4(127, 0, 0, 1, 0);
    fx_session_udp *server_socket = fx_session_udp_open(&loopback, false, NULL);
    fx_session_udp *client_socket = fx_session_udp_open(&loopback, false, NULL);
    FX_REQUIRE(server_socket && client_socket);
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    fx_session_client_config_default(&cc, protocol);
    fx_session_server *server = fx_session_server_create(fx_session_udp_transport(server_socket), &sc);
    fx_session_client *client = fx_session_client_create(fx_session_udp_transport(client_socket), &cc);
    fx_session_address at = fx_session_address_ip4(127, 0, 0, 1, fx_session_udp_port(server_socket));
    uint64_t now = 0;
    FX_CHECK(fx_session_client_connect(client, now, &at, "udp", 3) == FX_SESSION_OK);
    bool echoed = false, broken = false;
    for (int tries = 0; !echoed && tries < 20000; tries++) {
        now += MS;
        fx_session_server_update(server, now);
        fx_session_client_update(client, now);
        fx_session_event e;
        while (fx_session_server_next(server, &e)) {
            if (e.kind == FX_SESSION_MESSAGE) fx_session_server_send(server, e.client, FX_SESSION_UNRELIABLE, e.data, e.len);
        }
        while (fx_session_client_next(client, &e)) {
            if (e.kind == FX_SESSION_CONNECTED) fx_session_client_send(client, FX_SESSION_RELIABLE, "ping", 4);
            else if (e.kind == FX_SESSION_MESSAGE) echoed = e.len == 4 && !memcmp(e.data, "ping", 4);
            else broken = true;
        }
    }
    FX_CHECK(echoed && !broken);
    fx_session_client_destroy(client);
    fx_session_server_destroy(server);
    fx_session_udp_close(client_socket);
    fx_session_udp_close(server_socket);

    fx_session_address parsed;
    FX_CHECK(fx_session_address_parse("192.168.1.20", 27015, &parsed) && fx_session_address_is_ip4(&parsed) && parsed.ip[15] == 20 && parsed.port == 27015);
    FX_CHECK(fx_session_address_parse("::1", 5, &parsed) && !fx_session_address_is_ip4(&parsed) && parsed.ip[15] == 1);
    FX_CHECK(!fx_session_address_parse("not an address", 5, &parsed));
}

static void test_noise(void) {
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    sc.name = "x";
    fx_session_client_config_default(&cc, protocol);
    world w;
    world_init(&w, (fx_session_network_conditions){0}, &sc, &cc);
    world_connect(&w, 0, "");
    for (int t = 0; t < 10; t++) world_tick(&w, 16 * MS);
    fx_session_transport noise = fx_session_endpoint_transport(fx_session_network_endpoint(w.network, 50002));
    uint8_t packet[FX_SESSION_MAX_DATAGRAM];
    for (int i = 0; i < 20000; i++) {
        size_t len = rng() % (sizeof packet + 1);
        for (size_t k = 0; k < len; k++) packet[k] = (uint8_t)rng();
        if (len) packet[0] = (uint8_t)(rng() % 9);
        noise.send(noise.self, &w.server_address, packet, len);
        uint64_t now = fx_session_network_now(w.network) + 1;
        fx_session_network_set_now(w.network, now);
        fx_session_server_update(w.server, now);
    }
    FX_CHECK(fx_session_server_clients(w.server) == 1);
    world_free(&w);

    /* Sealed with the right key, but of no sense: refused, or taken as what it
     * happens to say, and never a crash. */
    fx_session_keys keys;
    memset(keys.send, 1, 32), memset(keys.receive, 2, 32);
    fx_session_connection *c = fx_session_connection_create(NULL, protocol, &keys, 0);
    uint8_t plain[FX_SESSION_MAX_DATAGRAM - FX_SESSION_SEALED_OVERHEAD], ad[9] = {5};
    memcpy(ad + 1, &protocol, 8);
    for (uint64_t n = 1; n < 20000; n++) {
        size_t len = rng() % (sizeof plain + 1);
        for (size_t k = 0; k < len; k++) plain[k] = (uint8_t)rng();
        if (len > 7) plain[7] &= 7;
        packet[0] = 5;
        memcpy(packet + 1, &n, 8);
        fx_session_seal(packet + 9, plain, len, ad, 9, n, keys.receive);
        fx_session_connection_receive(c, 0, packet, 9 + len + 16);
        fx_session_message m;
        while (fx_session_connection_next(c, &m)) {}
        fx_session_connection_clear_broken(c);
    }
    fx_session_connection_destroy(c);
}

/* --- Across NATs ------------------------------------------------------------------ */

typedef struct nat_world {
    fx_session_network *network;
    fx_session_endpoint *rendezvous_end, *server_end, *player_end;
    fx_session_address rendezvous_address;
    fx_session_rendezvous *rendezvous;
    fx_session_nat *server_nat, *player_nat;
    fx_session_server *server;
    fx_session_client *player;
    bool connected, ok;
    int server_got, player_got;
} nat_world;

static void nat_init(nat_world *w, fx_session_nat_kind server_kind, fx_session_nat_kind player_kind) {
    memset(w, 0, sizeof *w);
    w->ok = true;
    w->network = fx_session_network_create(&(fx_session_network_conditions){15 * MS, 5 * MS, 0, 0}, 7);
    w->rendezvous_end = fx_session_network_endpoint(w->network, 27000);
    w->rendezvous_address = fx_session_endpoint_address(w->rendezvous_end);
    w->rendezvous = fx_session_rendezvous_create(fx_session_endpoint_transport(w->rendezvous_end), NULL, 1);
    fx_session_nat_box *server_box = fx_session_network_nat(w->network, server_kind, 198, 51, 100, 1);
    fx_session_nat_box *player_box = fx_session_network_nat(w->network, player_kind, 203, 0, 113, 1);
    w->server_end = fx_session_network_endpoint_behind(w->network, server_box, 27015);
    w->player_end = fx_session_network_endpoint_behind(w->network, player_box, 40000);
    w->server_nat = fx_session_nat_create(fx_session_endpoint_transport(w->server_end), &w->rendezvous_address, protocol, NULL, 2);
    w->player_nat = fx_session_nat_create(fx_session_endpoint_transport(w->player_end), &w->rendezvous_address, protocol, NULL, 3);
    fx_session_server_config sc;
    fx_session_client_config cc;
    fx_session_server_config_default(&sc, protocol);
    fx_session_client_config_default(&cc, protocol);
    w->server = fx_session_server_create(fx_session_nat_transport(w->server_nat), &sc);
    w->player = fx_session_client_create(fx_session_nat_transport(w->player_nat), &cc);
}

static void nat_free(nat_world *w) {
    fx_session_client_destroy(w->player);
    fx_session_server_destroy(w->server);
    fx_session_nat_destroy(w->player_nat);
    fx_session_nat_destroy(w->server_nat);
    fx_session_rendezvous_destroy(w->rendezvous);
    fx_session_network_destroy(w->network);
}

static void nat_tick(nat_world *w) {
    uint64_t now = fx_session_network_now(w->network) + 16 * MS;
    fx_session_network_set_now(w->network, now);
    fx_session_rendezvous_update(w->rendezvous, now);
    fx_session_nat_update(w->server_nat, now);
    fx_session_nat_update(w->player_nat, now);
    fx_session_server_update(w->server, now);
    fx_session_client_update(w->player, now);
    fx_session_event e;
    while (fx_session_server_next(w->server, &e)) {
        if (e.kind == FX_SESSION_CONNECTED) fx_session_server_send(w->server, e.client, FX_SESSION_RELIABLE, "welcome", 7);
        else if (e.kind == FX_SESSION_MESSAGE) w->ok &= e.len == 2 && !memcmp(e.data, "hi", 2), w->server_got++;
    }
    while (fx_session_client_next(w->player, &e)) {
        if (e.kind == FX_SESSION_CONNECTED) w->connected = true, fx_session_client_send(w->player, FX_SESSION_RELIABLE, "hi", 2);
        else if (e.kind == FX_SESSION_MESSAGE) w->ok &= e.len == 7 && !memcmp(e.data, "welcome", 7), w->player_got++;
    }
}

/* The server listed, found and introduced to: its id. */
static uint64_t nat_introduced(nat_world *w) {
    fx_session_nat_register(w->server_nat, fx_session_network_now(w->network), "Teszt", "de_dust2", 0, 10);
    for (int t = 0; t < 10; t++) nat_tick(w);
    uint64_t id = 0;
    fx_session_address public_address;
    FX_REQUIRE(fx_session_nat_id(w->server_nat, &id, &public_address));
    /* The world sees it at its NAT's address, not its own. */
    FX_CHECK(public_address.ip[12] == 198);
    fx_session_nat_search(w->player_nat);
    for (int t = 0; t < 10; t++) nat_tick(w);
    FX_REQUIRE(fx_session_nat_count(w->player_nat) == 1);
    const fx_session_found *f = fx_session_nat_found(w->player_nat, 0);
    FX_CHECK(!strcmp(f->name, "Teszt") && !strcmp(f->info, "de_dust2") && f->id == id);
    fx_session_nat_introduce(w->player_nat, fx_session_network_now(w->network), f->id);
    for (int t = 0; t < 10 && !fx_session_nat_direct(w->player_nat, NULL); t++) nat_tick(w);
    FX_CHECK(fx_session_nat_direct(w->player_nat, NULL));
    return id;
}

static bool nat_joins(nat_world *w, const fx_session_address *address, int ticks) {
    fx_session_client_connect(w->player, fx_session_network_now(w->network), address, "player", 6);
    for (int t = 0; t < ticks && !w->connected; t++) nat_tick(w);
    return w->connected;
}

static void test_nat_direct(void) {
    nat_world w;
    nat_init(&w, FX_SESSION_RESTRICTED, FX_SESSION_RESTRICTED);
    nat_introduced(&w);
    fx_session_address direct;
    fx_session_nat_direct(w.player_nat, &direct);
    FX_CHECK(nat_joins(&w, &direct, 60));
    for (int t = 0; t < 30; t++) nat_tick(&w);
    FX_CHECK(w.ok && w.server_got == 1 && w.player_got == 1);
    /* Not through the rendezvous: the server has the player at their NAT's address. */
    FX_CHECK(fx_session_rendezvous_relayed(w.rendezvous) == 0);
    fx_session_address player;
    FX_CHECK(fx_session_server_address_of(w.server, fx_session_client_slot(w.player), &player) && player.ip[12] == 203);
    nat_free(&w);
}

static void test_nat_relayed(void) {
    nat_world w;
    nat_init(&w, FX_SESSION_SYMMETRIC, FX_SESSION_SYMMETRIC);
    uint64_t id = nat_introduced(&w);
    /* Directly: nothing comes back. */
    fx_session_address direct;
    fx_session_nat_direct(w.player_nat, &direct);
    FX_CHECK(!nat_joins(&w, &direct, 60));
    fx_session_client_disconnect(w.player, fx_session_network_now(w.network));
    /* Through the rendezvous: joined, and the messages go both ways. */
    fx_session_address relayed = fx_session_relayed(id);
    FX_CHECK(nat_joins(&w, &relayed, 60));
    for (int t = 0; t < 30; t++) nat_tick(&w);
    FX_CHECK(w.ok && w.server_got == 1 && w.player_got == 1);
    FX_CHECK(fx_session_rendezvous_relayed(w.rendezvous) > 4);
    fx_session_address player;
    FX_CHECK(fx_session_server_address_of(w.server, fx_session_client_slot(w.player), &player) && fx_session_is_relayed(&player));
    nat_free(&w);
}

static void test_nat_forgotten(void) {
    nat_world w;
    nat_init(&w, FX_SESSION_FULL_CONE, FX_SESSION_FULL_CONE);
    uint64_t id = nat_introduced(&w);
    fx_session_nat_unregister(w.server_nat);
    /* Past the rendezvous's time to forget it. */
    for (int t = 0; t < 2000; t++) nat_tick(&w);
    fx_session_nat_search(w.player_nat);
    for (int t = 0; t < 10; t++) nat_tick(&w);
    FX_CHECK(fx_session_nat_count(w.player_nat) == 0);
    fx_session_nat_introduce(w.player_nat, fx_session_network_now(w.network), id);
    for (int t = 0; t < 10; t++) nat_tick(&w);
    FX_CHECK(fx_session_nat_gone(w.player_nat));
    nat_free(&w);
}

static void test_nat_noise(void) {
    nat_world w;
    nat_init(&w, FX_SESSION_FULL_CONE, FX_SESSION_FULL_CONE);
    nat_introduced(&w);
    fx_session_transport noise = fx_session_endpoint_transport(fx_session_network_endpoint(w.network, 31000));
    uint8_t buffer[1300];
    for (int i = 0; i < 2000; i++) {
        size_t n = rng() % (sizeof buffer + 1);
        for (size_t k = 0; k < n; k++) buffer[k] = (uint8_t)rng();
        if (n && rng() % 2) buffer[0] = (uint8_t)(65 + rng() % 13);
        noise.send(noise.self, &w.rendezvous_address, buffer, n);
    }
    /* A player's token answered by someone who is not their server. */
    uint8_t forged[20] = {75};
    noise.send(noise.self, &w.rendezvous_address, forged, sizeof forged);
    for (int t = 0; t < 20; t++) nat_tick(&w);
    FX_CHECK(fx_session_rendezvous_relayed(w.rendezvous) == 0);
    FX_CHECK(fx_session_rendezvous_servers(w.rendezvous, protocol) == 1);
    nat_free(&w);
}

int main(void) {
    test_x25519();
    test_keys();
    test_seal();
    test_bits();
    test_reliable();
    test_sequenced();
    test_replay();
    test_budget();
    test_limits();
    test_timeout();
    test_join();
    test_full();
    test_kick_and_timeout();
    test_server_key();
    test_forged();
    test_handshake_cap();
    test_lan();
    test_close();
    test_udp();
    test_noise();
    test_nat_direct();
    test_nat_relayed();
    test_nat_forgotten();
    test_nat_noise();
    return fx_test_result("fluxion_session.h");
}
