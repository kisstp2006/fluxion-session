/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* fluxion-rendezvous: a rendezvous server, for a machine the internet can
 * reach - a VPS, a forwarded port at home. Games' servers say they are there,
 * players find and are introduced to them, and it carries the sessions no NAT
 * lets through.
 *
 *     fluxion-rendezvous                 # UDP 27000
 *     fluxion-rendezvous --port 27100
 *
 * Every minute it says how many servers and links it keeps, and what it
 * carried. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "fluxion_session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if FX_PLATFORM_WINDOWS
#include <windows.h>
static uint64_t now_ns(void) {
    static LARGE_INTEGER frequency;
    LARGE_INTEGER t;
    if (!frequency.QuadPart) QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&t);
    return (uint64_t)((double)t.QuadPart * 1e9 / (double)frequency.QuadPart);
}
static void nap(void) { Sleep(1); }
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
static void nap(void) {
    struct timespec t = {0, 1000000};
    nanosleep(&t, NULL);
}
#endif

int main(int argc, char **argv) {
    unsigned port = 27000;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) {
            char *end;
            unsigned long p = strtoul(argv[++i], &end, 10);
            if (*end || p == 0 || p > 65535) {
                fprintf(stderr, "--port wants a number: %s\n", argv[i]);
                return 1;
            }
            port = (unsigned)p;
        } else if (!strcmp(argv[i], "--help")) {
            printf("fluxion-rendezvous [--port 27000]\n");
            return 0;
        }
    }
    fx_session_address at = fx_session_address_ip4(0, 0, 0, 0, (uint16_t)port);
    fx_session_error error;
    fx_session_udp *socket = fx_session_udp_open(&at, false, &error);
    if (!socket) {
        fprintf(stderr, "UDP port %u did not open: %s\n", port, fx_session_error_name(error));
        return 1;
    }
    uint64_t seed;
    fx_session_random(&seed, sizeof seed);
    fx_session_rendezvous *rendezvous = fx_session_rendezvous_create(fx_session_udp_transport(socket), NULL, seed);
    printf("a rendezvous on UDP port %u\n", port);
    fflush(stdout);
    uint64_t said = now_ns();
    for (;;) {
        uint64_t now = now_ns();
        fx_session_rendezvous_update(rendezvous, now);
        if (now - said >= 60000000000ull) {
            said = now;
            printf("%zu servers, %zu links; %llu datagrams carried, %llu dropped\n", fx_session_rendezvous_servers(rendezvous, 0), fx_session_rendezvous_links(rendezvous),
                   (unsigned long long)fx_session_rendezvous_relayed(rendezvous), (unsigned long long)fx_session_rendezvous_dropped(rendezvous));
            fflush(stdout);
        }
        nap();
    }
}
