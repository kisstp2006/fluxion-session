/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* A session's costs, timed: packing a snapshot into bits and reading it back,
 * sealing and opening a datagram, a client joining (the key agreement
 * included), a server's tick with sixteen clients, and a large reliable
 * message carried across.
 *
 *   zig build bench                              timings, printed
 *   zig build bench -- --out session.json        and written as fluxion-bench-v1
 *   zig build bench -- --only tick               the cases whose name has this in it
 *   zig build bench -- --rounds 15               more rounds (9 by default)
 *
 * The sessions run over the network in memory, with no latency and no loss,
 * so what is timed is this library's work and the copy into and out of that
 * network, not a kernel's. Each round repeats the operation until it has
 * taken at least 30 ms; the median and the 95th percentile of the rounds are
 * kept, per operation. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "fluxion_session.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static uint64_t now_ns(void) {
    static LARGE_INTEGER f;
    LARGE_INTEGER t;
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (uint64_t)((double)t.QuadPart * 1e9 / (double)f.QuadPart);
}
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
#endif

#define MS 1000000ull
static const uint64_t protocol = 0xF1C5BE7C;
static uint8_t server_secret[32];
static volatile uint64_t sink;

/* --- Snapshots ---------------------------------------------------------------------- */

typedef struct entity {
    uint32_t id;
    float x, y, z, yaw, pitch;
    uint8_t health;
    bool crouched, firing;
} entity;

#define ENTITIES 64
#define TICK_CLIENTS 16
static entity entities[ENTITIES];

static uint64_t seed = 0x5eed5e55;
static uint64_t next_random(void) {
    seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
    return seed;
}
static float random_float(void) { return (float)(next_random() >> 40) / 16777216.0f; }

static size_t pack_snapshot(uint8_t *buffer, size_t cap) {
    fx_session_bits w = fx_session_bits_writer(buffer, cap);
    fx_session_bits_write_varint(&w, ENTITIES);
    for (int i = 0; i < ENTITIES; i++) {
        const entity *e = &entities[i];
        fx_session_bits_write_varint(&w, e->id);
        fx_session_bits_write_quantized(&w, e->x, -2048, 2048, 1.0f / 32);
        fx_session_bits_write_quantized(&w, e->y, 0, 256, 1.0f / 32);
        fx_session_bits_write_quantized(&w, e->z, -2048, 2048, 1.0f / 32);
        fx_session_bits_write_angle(&w, e->yaw);
        fx_session_bits_write_quantized(&w, e->pitch, -0.5f, 0.5f, 1.0f / 1024);
        fx_session_bits_write(&w, e->health, 7);
        fx_session_bits_write_bool(&w, e->crouched);
        fx_session_bits_write_bool(&w, e->firing);
    }
    return w.failed ? 0 : fx_session_bits_used(&w);
}

static uint8_t snapshot[FX_SESSION_MAX_PIECE];
static size_t snapshot_len;

static int pack_only(void *ctx) {
    (void)ctx;
    uint8_t buffer[FX_SESSION_MAX_PIECE];
    size_t n = pack_snapshot(buffer, sizeof buffer);
    sink += n + buffer[n / 2];
    return n != 0;
}

static int read_snapshot(void *ctx) {
    (void)ctx;
    fx_session_bits r = fx_session_bits_reader(snapshot, snapshot_len);
    uint64_t n = fx_session_bits_read_varint(&r);
    float sum = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t id = fx_session_bits_read_varint(&r);
        float x = fx_session_bits_read_quantized(&r, -2048, 2048, 1.0f / 32);
        float y = fx_session_bits_read_quantized(&r, 0, 256, 1.0f / 32);
        float z = fx_session_bits_read_quantized(&r, -2048, 2048, 1.0f / 32);
        float yaw = fx_session_bits_read_angle(&r);
        float pitch = fx_session_bits_read_quantized(&r, -0.5f, 0.5f, 1.0f / 1024);
        uint64_t health = fx_session_bits_read(&r, 7);
        bool crouched = fx_session_bits_read_bool(&r);
        bool firing = fx_session_bits_read_bool(&r);
        sum += x + y + z + yaw + pitch + (float)(health + id) + (float)(crouched + firing);
    }
    sink += (uint64_t)sum;
    return !r.failed;
}

/* --- Sealing ------------------------------------------------------------------------ */

typedef struct sealing {
    const uint8_t *message;
    size_t len;
    uint8_t key[32];
} sealing;

static int seal(void *ctx) {
    sealing *s = ctx;
    uint8_t out[FX_SESSION_MAX_DATAGRAM];
    fx_session_seal(out, s->message, s->len, "head", 4, 1, s->key);
    sink += out[s->len];
    return 1;
}

static int open_sealed(void *ctx) {
    sealing *s = ctx;
    uint8_t out[FX_SESSION_MAX_DATAGRAM];
    if (fx_session_open(out, s->message, s->len, "head", 4, 1, s->key)) return 0;
    sink += out[0];
    return 1;
}

/* --- Sessions ----------------------------------------------------------------------- */

typedef struct world {
    fx_session_network *network;
    fx_session_endpoint *server_end;
    fx_session_server *server;
    fx_session_client *clients[TICK_CLIENTS];
    int count;
} world;

static void world_tick(world *w, uint64_t step) {
    uint64_t now = fx_session_network_now(w->network) + step;
    fx_session_network_set_now(w->network, now);
    fx_session_server_update(w->server, now);
    for (int i = 0; i < w->count; i++) fx_session_client_update(w->clients[i], now);
}

static int world_init(world *w, int count, const fx_session_connection_config *connection) {
    w->count = count;
    w->network = fx_session_network_create(NULL, 7);
    w->server_end = fx_session_network_endpoint(w->network, 27015);
    fx_session_server_config sc;
    fx_session_server_config_default(&sc, protocol);
    sc.max_clients = TICK_CLIENTS;
    sc.secret_key = server_secret;
    sc.connection = *connection;
    w->server = fx_session_server_create(fx_session_endpoint_transport(w->server_end), &sc);
    fx_session_address at = fx_session_endpoint_address(w->server_end);
    fx_session_client_config cc;
    fx_session_client_config_default(&cc, protocol);
    cc.connection = *connection;
    for (int i = 0; i < count; i++) {
        w->clients[i] = fx_session_client_create(fx_session_endpoint_transport(fx_session_network_endpoint(w->network, (uint16_t)(40000 + i))), &cc);
        fx_session_client_connect(w->clients[i], fx_session_network_now(w->network), &at, "player", 6);
    }
    int joined = 0;
    for (int t = 0; t < 200; t++) {
        world_tick(w, MS);
        fx_session_event e;
        while (fx_session_server_next(w->server, &e)) joined += e.kind == FX_SESSION_CONNECTED;
        for (int i = 0; i < count; i++) {
            while (fx_session_client_next(w->clients[i], &e)) {}
        }
        if (joined == count) return 1;
    }
    return 0;
}

static void world_free(world *w) {
    for (int i = 0; i < w->count; i++) fx_session_client_destroy(w->clients[i]);
    fx_session_server_destroy(w->server);
    fx_session_network_destroy(w->network);
}

/* One client joins a server, from nothing: request, challenge, the key
 * agreement on both ends, accepted. */
static int join(void *ctx) {
    (void)ctx;
    fx_session_network *network = fx_session_network_create(NULL, 3);
    fx_session_endpoint *server_end = fx_session_network_endpoint(network, 27015);
    fx_session_endpoint *client_end = fx_session_network_endpoint(network, 40000);
    fx_session_server_config sc;
    fx_session_server_config_default(&sc, protocol);
    sc.secret_key = server_secret;
    fx_session_server *server = fx_session_server_create(fx_session_endpoint_transport(server_end), &sc);
    fx_session_client_config cc;
    fx_session_client_config_default(&cc, protocol);
    fx_session_client *client = fx_session_client_create(fx_session_endpoint_transport(client_end), &cc);
    fx_session_address at = fx_session_endpoint_address(server_end);
    fx_session_client_connect(client, 0, &at, "player", 6);
    int ok = 0;
    for (int t = 0; t < 50 && !ok; t++) {
        uint64_t now = fx_session_network_now(network) + MS;
        fx_session_network_set_now(network, now);
        fx_session_client_update(client, now);
        fx_session_server_update(server, now);
        fx_session_event e;
        while (fx_session_server_next(server, &e)) {}
        while (fx_session_client_next(client, &e)) {
            if (e.kind == FX_SESSION_CONNECTED) ok = 1;
            else if (e.kind == FX_SESSION_DISCONNECTED) ok = -1;
        }
    }
    fx_session_client_destroy(client);
    fx_session_server_destroy(server);
    fx_session_network_destroy(network);
    return ok == 1;
}

/* A server's frame: a snapshot to every client, every client's input in, and
 * both ends updated. */
static int server_tick(void *ctx) {
    world *w = ctx;
    fx_session_server_broadcast(w->server, FX_SESSION_SEQUENCED, snapshot, snapshot_len);
    for (int i = 0; i < w->count; i++) {
        if (fx_session_client_send(w->clients[i], FX_SESSION_UNRELIABLE, snapshot, 40)) return 0;
    }
    world_tick(w, 16 * MS);
    size_t got = 0;
    fx_session_event e;
    while (fx_session_server_next(w->server, &e)) {
        if (e.kind == FX_SESSION_DISCONNECTED) return 0;
        got += e.kind == FX_SESSION_MESSAGE;
    }
    for (int i = 0; i < w->count; i++) {
        while (fx_session_client_next(w->clients[i], &e)) {
            if (e.kind == FX_SESSION_DISCONNECTED) return 0;
            got += e.len;
        }
    }
    sink += got;
    return 1;
}

static uint8_t *big_message;
#define BIG (64 * 1024)

/* A 64 KiB reliable message from client to server, sent until it has arrived
 * whole. */
static int carry_reliable(void *ctx) {
    world *w = ctx;
    if (fx_session_client_send(w->clients[0], FX_SESSION_RELIABLE, big_message, BIG)) return 0;
    fx_session_event e;
    for (int t = 0; t < 1000; t++) {
        world_tick(w, MS);
        while (fx_session_client_next(w->clients[0], &e)) {}
        while (fx_session_server_next(w->server, &e)) {
            if (e.kind == FX_SESSION_DISCONNECTED) return 0;
            if (e.kind == FX_SESSION_MESSAGE && e.len == BIG) {
                sink += e.data[0];
                /* Let the acknowledgements back before the next one. */
                world_tick(w, MS);
                while (fx_session_client_next(w->clients[0], &e)) {}
                return 1;
            }
        }
    }
    return 0;
}

/* --- Timing, and fluxion-bench-v1 ---------------------------------------------------- */

typedef int (*op_fn)(void *ctx);
typedef struct timing {
    uint64_t median, p95, iters;
} timing;

static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static int measure(int rounds, void *ctx, op_fn op, timing *t) {
    if (!op(ctx)) return 0;
    uint64_t reps = 1;
    for (;;) {
        uint64_t s = now_ns();
        for (uint64_t i = 0; i < reps; i++)
            if (!op(ctx)) return 0;
        uint64_t took = now_ns() - s;
        if (took >= 30 * MS) break;
        reps = took == 0 ? reps * 16 : (reps + 1 > reps * 30 * MS / took + reps / 8 ? reps + 1 : reps * 30 * MS / took + reps / 8);
    }
    uint64_t samples[64];
    for (int r = 0; r < rounds; r++) {
        uint64_t s = now_ns();
        for (uint64_t i = 0; i < reps; i++)
            if (!op(ctx)) return 0;
        samples[r] = (now_ns() - s) / reps;
    }
    qsort(samples, (size_t)rounds, sizeof *samples, compare);
    size_t p95 = ((size_t)rounds * 95 + 99) / 100 - 1;
    if (p95 > (size_t)rounds - 1) p95 = (size_t)rounds - 1;
    t->median = samples[rounds / 2], t->p95 = samples[p95], t->iters = reps * (uint64_t)rounds;
    return 1;
}

typedef struct result {
    char name[48];
    timing t;
    uint64_t bytes, items;
} result;

static result results[16];
static int result_count, rounds = 9;
static const char *only;

static void duration(char *out, uint64_t ns) {
    if (ns < 10000) sprintf(out, "%9llu ns", (unsigned long long)ns);
    else if (ns < 10 * MS) sprintf(out, "%9.2f us", (double)ns / 1000);
    else sprintf(out, "%9.2f ms", (double)ns / MS);
}

static double mb_s(uint64_t bytes, uint64_t ns) {
    return (double)bytes / (1024.0 * 1024.0) / ((double)(ns ? ns : 1) / 1e9);
}

static void run(const char *name, uint64_t bytes, uint64_t items, op_fn op, void *ctx) {
    if (only && !strstr(name, only)) return;
    timing t;
    if (!measure(rounds, ctx, op, &t)) {
        fprintf(stderr, "%s: the operation failed\n", name);
        exit(1);
    }
    result *r = &results[result_count++];
    snprintf(r->name, sizeof r->name, "%s", name);
    r->t = t, r->bytes = bytes, r->items = items;
    char a[32], b[32];
    duration(a, t.median);
    duration(b, t.p95);
    printf("%-40s%s%s%10.1f%7.1f%%\n", name, a, b, mb_s(bytes, t.median), 100.0 * (double)(t.p95 - t.median) / (double)(t.median ? t.median : 1));
    fflush(stdout);
}

static int write_json(const char *path) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
#if defined(__x86_64__) || defined(_M_X64)
    const char *arch = "x86_64";
#elif defined(__aarch64__)
    const char *arch = "aarch64";
#else
    const char *arch = "other";
#endif
#ifdef _WIN32
    const char *os = "windows";
#elif defined(__ANDROID__)
    const char *os = "android";
#else
    const char *os = "linux";
#endif
    fprintf(f, "{\"schema\": \"fluxion-bench-v1\", \"lib\": \"session\", \"machine\": {\"cpu\": \"native\", \"arch\": \"%s\", \"os\": \"%s\"}, \"optimize\": \"ReleaseFast\", \"rounds\": %d,\n \"results\": [\n", arch, os, rounds);
    for (int i = 0; i < result_count; i++) {
        result *r = &results[i];
        double ns = (double)(r->t.median ? r->t.median : 1);
        fprintf(f, "  {\"lib\": \"session\", \"case\": \"%s\", \"better\": \"lower\", \"ns_median\": %llu, \"ns_p95\": %llu, \"bytes\": %llu, \"iters\": %llu, \"extra\": {\"spread_pct\": %.2f, \"ops_s\": %.2f",
                r->name, (unsigned long long)r->t.median, (unsigned long long)r->t.p95, (unsigned long long)r->bytes, (unsigned long long)r->t.iters,
                100.0 * (double)(r->t.p95 - r->t.median) / ns, 1e9 / ns);
        if (r->bytes) fprintf(f, ", \"mb_s\": %.2f", mb_s(r->bytes, r->t.median));
        if (r->items) fprintf(f, ", \"items\": %llu, \"items_s\": %.2f", (unsigned long long)r->items, (double)r->items * 1e9 / ns);
        fprintf(f, "}}%s\n", i + 1 < result_count ? "," : "");
    }
    fprintf(f, " ]}\n");
    fclose(f);
    printf("wrote %s\n", path);
    return 1;
}

int main(int argc, char **argv) {
    const char *out_path = NULL;
    for (int i = 1; i < argc; i++) {
        const char *value = i + 1 < argc ? argv[i + 1] : "";
        if (!strcmp(argv[i], "--out")) out_path = value, i++;
        else if (!strcmp(argv[i], "--only")) only = value, i++;
        else if (!strcmp(argv[i], "--rounds")) rounds = atoi(value), i++;
        else if (!strcmp(argv[i], "--quick")) rounds = 5;
        else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 1;
        }
    }
    if (rounds < 1) rounds = 1;
    if (rounds > 64) rounds = 64;
    memset(server_secret, 0x5e, sizeof server_secret);

    for (int k = 0; k < ENTITIES; k++) {
        entity *e = &entities[k];
        e->id = (uint32_t)(k * 7 + 3);
        e->x = random_float() * 4096 - 2048;
        e->y = random_float() * 256;
        e->z = random_float() * 4096 - 2048;
        e->yaw = random_float() * 6.2831853f;
        e->pitch = random_float() - 0.5f;
        e->health = (uint8_t)(next_random() % 101);
        e->crouched = next_random() & 1;
        e->firing = next_random() % 8 == 0;
    }
    snapshot_len = pack_snapshot(snapshot, sizeof snapshot);

    static uint8_t datagram[FX_SESSION_MAX_DATAGRAM - FX_SESSION_SEALED_OVERHEAD], small[64];
    static uint8_t sealed_datagram[sizeof datagram + 16], sealed_small[sizeof small + 16];
    for (size_t i = 0; i < sizeof datagram; i++) datagram[i] = (uint8_t)next_random();
    for (size_t i = 0; i < sizeof small; i++) small[i] = (uint8_t)next_random();
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)next_random();
    fx_session_seal(sealed_datagram, datagram, sizeof datagram, "head", 4, 1, key);
    fx_session_seal(sealed_small, small, sizeof small, "head", 4, 1, key);
    big_message = malloc(BIG);
    for (size_t i = 0; i < BIG; i++) big_message[i] = (uint8_t)next_random();

    printf("%-40s%12s%12s%10s%8s\n", "case", "median", "p95", "MB/s", "spread");
    run("bits-pack-snapshot-64", snapshot_len, ENTITIES, pack_only, NULL);
    run("bits-read-snapshot-64", snapshot_len, ENTITIES, read_snapshot, NULL);
    sealing s_big = {datagram, sizeof datagram, {0}}, s_small = {small, sizeof small, {0}};
    sealing o_big = {sealed_datagram, sizeof sealed_datagram, {0}}, o_small = {sealed_small, sizeof sealed_small, {0}};
    memcpy(s_big.key, key, 32), memcpy(s_small.key, key, 32), memcpy(o_big.key, key, 32), memcpy(o_small.key, key, 32);
    run("seal-1175", sizeof datagram, 1, seal, &s_big);
    run("open-1175", sizeof datagram, 1, open_sealed, &o_big);
    run("seal-64", sizeof small, 1, seal, &s_small);
    run("open-64", sizeof small, 1, open_sealed, &o_small);
    run("client-join", 0, 1, join, NULL);

    fx_session_connection_config connection = fx_session_connection_config_default();
    if (!only || strstr("server-tick-16-clients-snapshot", only)) {
        world w;
        if (!world_init(&w, TICK_CLIENTS, &connection)) return fprintf(stderr, "the clients did not join\n"), 1;
        run("server-tick-16-clients-snapshot", snapshot_len * TICK_CLIENTS, TICK_CLIENTS, server_tick, &w);
        world_free(&w);
    }
    if (!only || strstr("reliable-64k-message-client-to-server", only)) {
        /* A rate that does not hold the message back, so what is timed is the
         * work of cutting it up, sealing, acknowledging and joining it. */
        connection.rate = 1u << 30;
        world w;
        if (!world_init(&w, 1, &connection)) return fprintf(stderr, "the client did not join\n"), 1;
        run("reliable-64k-message-client-to-server", BIG, 1, carry_reliable, &w);
        world_free(&w);
    }
    printf("\nsnapshot of %d entities: %zu bytes\n", ENTITIES, snapshot_len);
    if (out_path && !write_json(out_path)) return fprintf(stderr, "%s could not be written\n", out_path), 1;
    return 0;
}
