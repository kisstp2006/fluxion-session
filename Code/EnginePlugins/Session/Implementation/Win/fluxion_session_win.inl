/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Windows: the system's randomness (BCryptGenRandom) and a Winsock UDP
 * socket that never waits. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <bcrypt.h>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

void fx_session_random(void *out, size_t len) {
    uint8_t *p = out;
    while (len) {
        ULONG n = len > 0x40000000 ? 0x40000000 : (ULONG)len;
        if (BCryptGenRandom(NULL, p, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) abort();
        p += n, len -= n;
    }
}

typedef SOCKET udp_socket;
#define UDP_INVALID INVALID_SOCKET

static INIT_ONCE wsa_once = INIT_ONCE_STATIC_INIT;
static BOOL wsa_ok;

static BOOL CALLBACK wsa_start(PINIT_ONCE once, PVOID parameter, PVOID *context) {
    (void)once, (void)parameter, (void)context;
    WSADATA data;
    wsa_ok = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    return TRUE;
}

static bool net_start(void) {
    InitOnceExecuteOnce(&wsa_once, wsa_start, NULL, NULL);
    return wsa_ok;
}

static void udp_close_socket(udp_socket s) {
    closesocket(s);
}

static bool udp_nonblocking(udp_socket s) {
    u_long on = 1;
    if (ioctlsocket(s, FIONBIO, &on) != 0) return false;
    /* A datagram refused on the way (a port that is closed) is told to the
     * next receive as a reset: not wanted, as the socket is not connected. */
    BOOL off = FALSE;
    DWORD got;
    WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof off, NULL, 0, &got, NULL, NULL);
    return true;
}

/* Skipped and tried again: a reset, or a datagram larger than the buffer. */
static bool udp_skippable(void) {
    int e = WSAGetLastError();
    return e == WSAECONNRESET || e == WSAEMSGSIZE || e == WSAENETRESET;
}

static bool udp_would_block(void) {
    return WSAGetLastError() == WSAEWOULDBLOCK;
}

typedef int socklen_type;
#define UDP_SEND(s, data, len, to, to_len) sendto((s), (const char *)(data), (int)(len), 0, (to), (to_len))
#define UDP_RECV(s, buf, cap, from, from_len) recvfrom((s), (char *)(buf), (int)(cap), 0, (from), (from_len))
