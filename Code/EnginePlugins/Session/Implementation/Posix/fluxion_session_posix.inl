/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Linux, Android and the BSDs: the system's randomness and a UDP socket that
 * never waits. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#if defined(__linux__) && !defined(__ANDROID__)
#include <sys/syscall.h>
#endif

void fx_session_random(void *out, size_t len) {
#if defined(__ANDROID__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, len);
#else
    uint8_t *p = out;
    while (len) {
        long n = syscall(SYS_getrandom, p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            /* A kernel older than getrandom: its device. */
            FILE *f = fopen("/dev/urandom", "rb");
            if (!f || fread(p, 1, len, f) != len) abort();
            fclose(f);
            return;
        }
        p += n, len -= (size_t)n;
    }
#endif
}

typedef int udp_socket;
#define UDP_INVALID (-1)

static bool net_start(void) {
    return true;
}

static void udp_close_socket(udp_socket s) {
    close(s);
}

static bool udp_nonblocking(udp_socket s) {
    int flags = fcntl(s, F_GETFL, 0);
    return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool udp_skippable(void) {
    return errno == ECONNREFUSED || errno == EINTR || errno == EMSGSIZE;
}

static bool udp_would_block(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK;
}

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef socklen_t socklen_type;
#define UDP_SEND(s, data, len, to, to_len) sendto((s), (data), (len), MSG_NOSIGNAL, (to), (to_len))
#define UDP_RECV(s, buf, cap, from, from_len) recvfrom((s), (buf), (cap), 0, (from), (from_len))
