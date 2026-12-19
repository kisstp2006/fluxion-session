/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Fluxion Session: sessions for networked games, over UDP. A server that
 * clients join, every packet sealed, and three channels a message can go on.
 *
 *     // The server: a dedicated one, or the host's own beside its client.
 *     fx_session_address at = fx_session_address_ip4(0, 0, 0, 0, 27015);
 *     fx_session_udp *socket = fx_session_udp_open(&at, false, NULL);
 *     fx_session_server_config config;
 *     fx_session_server_config_default(&config, 0xC520001);   // what game, what version
 *     config.max_clients = 10;
 *     config.name = "My server", config.info = "de_dust2";
 *     fx_session_server *server = fx_session_server_create(fx_session_udp_transport(socket), &config);
 *
 *     // Each tick:
 *     fx_session_server_update(server, now_ns);
 *     fx_session_event e;
 *     while (fx_session_server_next(server, &e)) { ... e.kind, e.client, e.data ... }
 *     fx_session_server_broadcast(server, FX_SESSION_SEQUENCED, snapshot, snapshot_len);
 *
 * The time passed in is nanoseconds of a clock that only goes forward.
 * Nothing in the library reads the clock or waits: update takes what has
 * come, sends what is waiting, and returns. A message or a hello received is
 * good until the next call of next.
 *
 * Every packet after the handshake is sealed with ChaCha20-Poly1305, a key
 * each way drawn with HKDF-SHA256 from an X25519 agreement; a packet changed,
 * forged or played again is refused. A server keeps no state for a stranger
 * until the stranger returns the cookie only its real address received. */
#ifndef FLUXION_SESSION_H
#define FLUXION_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <math.h>
#include <string.h>

#include "fluxion_basics.h"

#define FX_SESSION_ABI_VERSION 1u

#if !defined(FX_SESSION_SHARED)
#define FX_SESSION_API
#elif defined(FX_SESSION_BUILD)
#define FX_SESSION_API FX_EXPORT
#else
#define FX_SESSION_API FX_IMPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* The largest datagram a session sends or takes: what crosses the internet
 * unsplit. */
#define FX_SESSION_MAX_DATAGRAM 1200
/* The most a client says of itself on joining: a name, a password, a token. */
#define FX_SESSION_MAX_HELLO 256
/* The largest unreliable or sequenced message: what one datagram carries. */
#define FX_SESSION_MAX_PIECE 1161
/* What a sealed packet adds: its kind, its number and its tag. */
#define FX_SESSION_SEALED_OVERHEAD 25
#define FX_SESSION_KEY_LENGTH 32
#define FX_SESSION_TAG_LENGTH 16

typedef enum fx_session_error {
    FX_SESSION_OK = 0,
    FX_SESSION_TOO_LARGE,      /* a message, or a hello, longer than allowed */
    FX_SESSION_QUEUE_FULL,     /* more reliable bytes waiting than max_queued */
    FX_SESSION_OUT_OF_MEMORY,
    FX_SESSION_NOT_CONNECTED,  /* no such client, or not joined yet */
    FX_SESSION_FORGED,         /* not sealed by the other end, or changed */
    FX_SESSION_REPLAYED,       /* a packet number taken before, or too old */
    FX_SESSION_MALFORMED,      /* opened, and of no sense */
    FX_SESSION_BAD_KEY,        /* a public key that is no key */
    FX_SESSION_SOCKET,         /* the socket did not open */
} fx_session_error;

/* Why a session ended. */
typedef enum fx_session_reason {
    FX_SESSION_LEFT = 1,          /* the other end said it was going */
    FX_SESSION_KICKED = 2,        /* the server sent the client away */
    FX_SESSION_TIMED_OUT = 3,     /* nothing came for too long, or no answer to joining */
    FX_SESSION_SERVER_CLOSED = 4, /* the server stopped */
    FX_SESSION_BROKEN = 5,        /* what came made no sense */
    FX_SESSION_FULL = 6,          /* the server had no room */
    FX_SESSION_REFUSED = 7,       /* the server would not take this client */
} fx_session_reason;

/* unreliable: arrives or not, in any order. sequenced: arrives or not, never
 * after a newer one. reliable: arrives once, in order, up to max_message,
 * sent in pieces when larger than a datagram. */
typedef enum fx_session_channel {
    FX_SESSION_UNRELIABLE = 0,
    FX_SESSION_SEQUENCED = 1,
    FX_SESSION_RELIABLE = 2,
} fx_session_channel;

/* FX_SESSION_ABI_VERSION of the library linked: a layer over it checks it. */
FX_SESSION_API uint32_t fx_session_abi_version(void);
FX_SESSION_API const char *fx_session_error_name(fx_session_error error);
FX_SESSION_API const char *fx_session_reason_name(fx_session_reason reason);

/* --- Addresses -------------------------------------------------------------- */

/* An address and its port: IPv6 bytes, an IPv4 one as it maps there
 * (::ffff:a.b.c.d). Two addresses are the same when their 18 bytes are. */
typedef struct fx_session_address {
    uint8_t ip[16];
    uint16_t port;
} fx_session_address;

FX_SESSION_API fx_session_address fx_session_address_ip4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port);
/* "192.168.1.20" or "::1", at port; false for neither. */
FX_SESSION_API bool fx_session_address_parse(const char *text, uint16_t port, fx_session_address *out);
FX_SESSION_API bool fx_session_address_equal(const fx_session_address *a, const fx_session_address *b);
FX_SESSION_API bool fx_session_address_is_ip4(const fx_session_address *a);

/* --- Transports -------------------------------------------------------------- */

/* The two things a session asks of where datagrams go: send this there, and
 * give me what came, without waiting. receive puts the next datagram, cut to
 * cap, into buffer and returns its length; -1 when none waits. */
typedef struct fx_session_transport {
    void *self;
    void (*send)(void *self, const fx_session_address *to, const void *data, size_t len);
    int (*receive)(void *self, fx_session_address *from, void *buffer, size_t cap);
} fx_session_transport;

/* A UDP socket, never waiting. Port 0 for any free one. What fails to go is
 * counted and let go, as UDP lets it go anyway. */
typedef struct fx_session_udp fx_session_udp;
FX_SESSION_API fx_session_udp *fx_session_udp_open(const fx_session_address *at, bool broadcast, fx_session_error *error);
FX_SESSION_API void fx_session_udp_close(fx_session_udp *udp);
FX_SESSION_API uint16_t fx_session_udp_port(const fx_session_udp *udp);
FX_SESSION_API uint64_t fx_session_udp_failed_sends(const fx_session_udp *udp);
FX_SESSION_API fx_session_transport fx_session_udp_transport(fx_session_udp *udp);

/* A network in memory, for tests: endpoints at addresses, datagrams between
 * them arriving after latency and up to jitter more, some lost, some twice,
 * NATs of three kinds between. Its time is set by the test. */
typedef struct fx_session_network fx_session_network;
typedef struct fx_session_endpoint fx_session_endpoint;
typedef struct fx_session_nat_box fx_session_nat_box;

typedef struct fx_session_network_conditions {
    uint64_t latency_ns;
    uint64_t jitter_ns;
    float loss;      /* the share lost, 0 to 1 */
    float duplicate; /* the share doubled */
} fx_session_network_conditions;

typedef enum fx_session_nat_kind {
    FX_SESSION_FULL_CONE,  /* one port outside, open to anyone once it sent */
    FX_SESSION_RESTRICTED, /* one port outside, open to whom it sent to: most home routers */
    FX_SESSION_SYMMETRIC,  /* a port for each address it sends to: no opening gets through */
} fx_session_nat_kind;

FX_SESSION_API fx_session_network *fx_session_network_create(const fx_session_network_conditions *conditions, uint64_t seed);
FX_SESSION_API void fx_session_network_destroy(fx_session_network *network);
FX_SESSION_API void fx_session_network_set_conditions(fx_session_network *network, const fx_session_network_conditions *conditions);
FX_SESSION_API uint64_t fx_session_network_now(const fx_session_network *network);
FX_SESSION_API void fx_session_network_set_now(fx_session_network *network, uint64_t now);
/* Datagrams sent, lost, and their bytes. */
FX_SESSION_API void fx_session_network_counts(const fx_session_network *network, uint64_t *sent, uint64_t *lost, uint64_t *bytes);
/* An endpoint at 127.0.0.1:port; one behind a NAT, at 10.0.0.1:port inside it. */
FX_SESSION_API fx_session_endpoint *fx_session_network_endpoint(fx_session_network *network, uint16_t port);
FX_SESSION_API fx_session_endpoint *fx_session_network_endpoint_behind(fx_session_network *network, fx_session_nat_box *box, uint16_t port);
/* A NAT, the world seeing those behind it at a.b.c.d. */
FX_SESSION_API fx_session_nat_box *fx_session_network_nat(fx_session_network *network, fx_session_nat_kind kind, uint8_t a, uint8_t b, uint8_t c, uint8_t d);
FX_SESSION_API fx_session_address fx_session_endpoint_address(const fx_session_endpoint *endpoint);
FX_SESSION_API fx_session_transport fx_session_endpoint_transport(fx_session_endpoint *endpoint);

/* --- Sealing ----------------------------------------------------------------- */

typedef struct fx_session_keys {
    uint8_t send[FX_SESSION_KEY_LENGTH];
    uint8_t receive[FX_SESSION_KEY_LENGTH];
} fx_session_keys;

/* len bytes of the system's randomness. */
FX_SESSION_API void fx_session_random(void *out, size_t len);
/* The X25519 public key of a secret one. */
FX_SESSION_API void fx_session_public_key(uint8_t public_key[32], const uint8_t secret_key[32]);
/* The keys of a session agreed with this end's secret and public keys and the
 * other's public one: both ends get the same two, each the other way round.
 * FX_SESSION_BAD_KEY for a public key that is no key. */
FX_SESSION_API fx_session_error fx_session_keys_agree(fx_session_keys *out, const uint8_t secret_key[32], const uint8_t own_public[32], const uint8_t other_public[32], bool client, uint64_t protocol, const uint8_t cookie[16]);
/* message sealed into out (len + 16 bytes) under key and packet number,
 * header vouched for but not hidden. A number is used once a key. */
FX_SESSION_API void fx_session_seal(uint8_t *out, const void *message, size_t len, const void *header, size_t header_len, uint64_t number, const uint8_t key[32]);
/* What sealed (a message and its tag) says, into out; FX_SESSION_FORGED if any
 * of it, or header, is not what was sealed. */
FX_SESSION_API fx_session_error fx_session_open(uint8_t *out, const void *sealed, size_t len, const void *header, size_t header_len, uint64_t number, const uint8_t key[32]);

/* --- Bits ------------------------------------------------------------------- */

/* Values of 1 to 64 bits, one after another, the first in the lowest bits of
 * the first byte: what keeps a game's state small on the wire. A writer that
 * runs out of room, or a reader of bytes that lie about their length, is
 * failed from there on: what it reads is 0, and failed says so once, at the
 * end, instead of after every value.
 *
 * Defined here, so that C inlines them and folds a quantised value's range
 * and step where they are constants; the library exports the same functions
 * to the C3 and C# layers. */
typedef struct fx_session_bits {
    uint8_t *data;
    size_t len;
    size_t at; /* bits */
    bool failed;
} fx_session_bits;

#if defined(FX_SESSION_IMPLEMENTATION)
#define FX_SESSION_BITS_FN FX_SESSION_API
#else
#define FX_SESSION_BITS_FN static inline
#endif

FX_SESSION_BITS_FN fx_session_bits fx_session_bits_writer(void *buffer, size_t len) {
    fx_session_bits w = {(uint8_t *)buffer, len, 0, false};
    return w;
}

FX_SESSION_BITS_FN fx_session_bits fx_session_bits_reader(const void *data, size_t len) {
    fx_session_bits r = {(uint8_t *)data, len, 0, false};
    return r;
}

FX_SESSION_BITS_FN void fx_session_bits_write(fx_session_bits *w, uint64_t value, unsigned count) {
    if (FX_UNLIKELY(w->failed || count > 64 || w->at + count > w->len * 8)) {
        w->failed = true;
        return;
    }
    if (!count) return;
    if (count < 64) value &= ((uint64_t)1 << count) - 1;
    size_t byte = w->at >> 3;
    unsigned shift = (unsigned)(w->at & 7), touched = (shift + count + 7) >> 3;
    uint8_t *p = w->data + byte;
    uint64_t lo = (shift ? (uint64_t)(p[0] & ((1u << shift) - 1)) : 0) | (value << shift);
    w->at += count;
    if (FX_LIKELY(byte + 8 <= w->len)) {
        memcpy(p, &lo, 8); /* little-endian, as every target is */
    } else {
        for (unsigned i = 0; i < touched && i < 8; i++) p[i] = (uint8_t)(lo >> (8 * i));
    }
    if (touched == 9) p[8] = (uint8_t)(value >> (64 - shift));
}

FX_SESSION_BITS_FN void fx_session_bits_write_bool(fx_session_bits *w, bool value) {
    fx_session_bits_write(w, value, 1);
}

/* Seven bits and a flag at a time, as many as it needs. */
FX_SESSION_BITS_FN void fx_session_bits_write_varint(fx_session_bits *w, uint64_t value) {
    for (;;) {
        uint64_t rest = value >> 7;
        fx_session_bits_write(w, (value & 0x7f) | (uint64_t)(rest != 0) << 7, 8);
        if (!rest) return;
        value = rest;
    }
}

/* How many steps of step min..max is, and the bits that many needs. */
FX_SESSION_BITS_FN uint64_t fx_session_bits_steps(float min, float max, float step) {
    return (uint64_t)ceilf((max - min) / step);
}

FX_SESSION_BITS_FN unsigned fx_session_bits_for(uint64_t count) {
    unsigned n = 0;
    while (count) n++, count >>= 1;
    return n ? n : 1;
}

/* value in min..max to step: the bits that range needs. */
FX_SESSION_BITS_FN void fx_session_bits_write_quantized(fx_session_bits *w, float value, float min, float max, float step) {
    uint64_t count = fx_session_bits_steps(min, max, step);
    float clamped = value < min ? min : value > max ? max : value;
    uint64_t index = (uint64_t)(int64_t)roundf((clamped - min) / step);
    fx_session_bits_write(w, index < count ? index : count, fx_session_bits_for(count));
}

/* An angle in radians, to a 65536th of a turn. */
FX_SESSION_BITS_FN void fx_session_bits_write_angle(fx_session_bits *w, float radians) {
    float turn = radians / (2.0f * 3.14159265358979323846f);
    float wrapped = turn - floorf(turn);
    fx_session_bits_write(w, (uint64_t)(int64_t)roundf(wrapped * 65536.0f) & 0xffff, 16);
}

FX_SESSION_BITS_FN void fx_session_bits_write_bytes(fx_session_bits *w, const void *data, size_t len) {
    fx_session_bits_write_varint(w, len);
    if (w->failed) return;
    const uint8_t *p = (const uint8_t *)data;
    if (!(w->at & 7)) {
        /* On a byte's edge: the bytes as they are. */
        if (w->at / 8 + len > w->len) {
            w->failed = true;
            return;
        }
        if (len) memcpy(w->data + w->at / 8, p, len);
        w->at += len * 8;
        return;
    }
    for (size_t i = 0; i < len; i++) fx_session_bits_write(w, p[i], 8);
}

/* Bytes used, the last part-filled one counted. */
FX_SESSION_BITS_FN size_t fx_session_bits_used(const fx_session_bits *w) {
    return (w->at + 7) / 8;
}

FX_SESSION_BITS_FN uint64_t fx_session_bits_read(fx_session_bits *r, unsigned count) {
    if (FX_UNLIKELY(r->failed || count > 64 || r->at + count > r->len * 8)) {
        r->failed = true;
        return 0;
    }
    if (!count) return 0;
    size_t byte = r->at >> 3;
    unsigned shift = (unsigned)(r->at & 7);
    const uint8_t *p = r->data + byte;
    uint64_t v = 0;
    if (FX_LIKELY(byte + 8 <= r->len)) {
        memcpy(&v, p, 8);
    } else {
        for (size_t i = 0; i < r->len - byte; i++) v |= (uint64_t)p[i] << (8 * i);
    }
    v >>= shift;
    if (shift + count > 64) v |= (uint64_t)p[8] << (64 - shift);
    if (count < 64) v &= ((uint64_t)1 << count) - 1;
    r->at += count;
    return v;
}

FX_SESSION_BITS_FN bool fx_session_bits_read_bool(fx_session_bits *r) {
    return fx_session_bits_read(r, 1) == 1;
}

/* Ten groups at most: a longer one is a lie. */
FX_SESSION_BITS_FN uint64_t fx_session_bits_read_varint(fx_session_bits *r) {
    uint64_t value = 0;
    for (unsigned shift = 0; shift < 70; shift += 7) {
        uint64_t b = fx_session_bits_read(r, 8), group = b & 0x7f;
        if (shift == 63 && group > 1) break;
        value |= group << shift;
        if (!(b >> 7)) return r->failed ? 0 : value;
    }
    r->failed = true;
    return 0;
}

FX_SESSION_BITS_FN float fx_session_bits_read_quantized(fx_session_bits *r, float min, float max, float step) {
    uint64_t count = fx_session_bits_steps(min, max, step);
    uint64_t index = fx_session_bits_read(r, fx_session_bits_for(count));
    if (index > count) {
        r->failed = true;
        return 0;
    }
    return min + (float)(int64_t)index * step;
}

/* An angle, in radians from 0 to a turn. */
FX_SESSION_BITS_FN float fx_session_bits_read_angle(fx_session_bits *r) {
    return (float)(int64_t)fx_session_bits_read(r, 16) / 65536.0f * 2.0f * 3.14159265358979323846f;
}

/* Bytes write_bytes wrote, no more than most and cap, into out: their length. */
FX_SESSION_BITS_FN size_t fx_session_bits_read_bytes(fx_session_bits *r, void *out, size_t cap, size_t most) {
    uint64_t told = fx_session_bits_read_varint(r);
    if (r->failed || told > most || told > cap) {
        r->failed = true;
        return 0;
    }
    uint8_t *o = (uint8_t *)out;
    if (!(r->at & 7)) {
        if (r->at / 8 + told > r->len) {
            r->failed = true;
            return 0;
        }
        if (told) memcpy(o, r->data + r->at / 8, (size_t)told);
        r->at += (size_t)told * 8;
        return (size_t)told;
    }
    for (size_t i = 0; i < told; i++) o[i] = (uint8_t)fx_session_bits_read(r, 8);
    return r->failed ? 0 : (size_t)told;
}

/* Whether every byte given was read: what a whole message should be. */
FX_SESSION_BITS_FN bool fx_session_bits_done(const fx_session_bits *r) {
    return !r->failed && (r->at + 7) / 8 == r->len;
}

/* --- Connections ------------------------------------------------------------ */

typedef struct fx_session_connection_config {
    uint32_t rate;         /* bytes a second sent at most; 256 KiB */
    uint64_t timeout_ns;   /* silence before the other end is taken for gone; 10 s */
    uint64_t keepalive_ns; /* silence this end keeps at most; 100 ms */
    uint32_t max_message;  /* the largest reliable message; 64 KiB, at most 255 pieces */
    uint32_t max_queued;   /* reliable bytes waiting at most; 1 MiB */
} fx_session_connection_config;

FX_SESSION_API fx_session_connection_config fx_session_connection_config_default(void);

typedef struct fx_session_stats {
    uint64_t sent_packets, sent_bytes;
    uint64_t received_packets, received_bytes;
    uint64_t lost_packets;     /* sent and never acknowledged */
    uint64_t dropped_messages; /* unreliable ones the budget let go */
    uint64_t refused_packets;  /* forged, played again, or of no sense */
    double rtt_ns;             /* the round trip, smoothed */
    float loss;                /* the share of packets lost, smoothed */
    uint32_t queued;           /* reliable bytes not yet acknowledged */
} fx_session_stats;

typedef struct fx_session_message {
    fx_session_channel channel;
    const uint8_t *data; /* good until the next call of next */
    size_t len;
} fx_session_message;

/* One end of a session once its keys are agreed. A Server and a Client each
 * hold theirs; it is here for a transport of a game's own making. */
typedef struct fx_session_connection fx_session_connection;
FX_SESSION_API fx_session_connection *fx_session_connection_create(const fx_session_connection_config *config, uint64_t protocol, const fx_session_keys *keys, uint64_t now);
FX_SESSION_API void fx_session_connection_destroy(fx_session_connection *c);
FX_SESSION_API fx_session_error fx_session_connection_send(fx_session_connection *c, fx_session_channel channel, const void *data, size_t len);
/* What waits, into as few datagrams to `to` as it fits, as many as the budget
 * allows; an acknowledgement, or a sign of life, if one is due. */
FX_SESSION_API void fx_session_connection_flush(fx_session_connection *c, uint64_t now, fx_session_transport out, const fx_session_address *to);
/* A data packet from the other end, opened and taken; one refused changes nothing. */
FX_SESSION_API fx_session_error fx_session_connection_receive(fx_session_connection *c, uint64_t now, const void *packet, size_t len);
FX_SESSION_API bool fx_session_connection_next(fx_session_connection *c, fx_session_message *out);
FX_SESSION_API bool fx_session_connection_timed_out(const fx_session_connection *c, uint64_t now);
/* The other end told this one has gone: three times, past the budget. */
FX_SESSION_API void fx_session_connection_say_gone(fx_session_connection *c, uint64_t now, fx_session_transport out, const fx_session_address *to, fx_session_reason reason);
/* Why the other end said it went; 0 while it has not. */
FX_SESSION_API int fx_session_connection_said_gone(const fx_session_connection *c);
/* Whether what came made no sense; clear lets it be heard again. */
FX_SESSION_API bool fx_session_connection_broken(const fx_session_connection *c);
FX_SESSION_API void fx_session_connection_clear_broken(fx_session_connection *c);
FX_SESSION_API void fx_session_connection_stats(const fx_session_connection *c, fx_session_stats *out);

/* --- Servers and clients ------------------------------------------------------ */

typedef enum fx_session_event_kind {
    FX_SESSION_NONE = 0,
    FX_SESSION_CONNECTED,    /* client took a slot (on a client: its slot), saying data */
    FX_SESSION_DISCONNECTED, /* reason why */
    FX_SESSION_MESSAGE,      /* data on channel */
} fx_session_event_kind;

typedef struct fx_session_event {
    fx_session_event_kind kind;
    fx_session_channel channel;
    fx_session_reason reason;
    uint16_t client;
    const uint8_t *data; /* a hello, or a message: good until the next call of next */
    size_t len;
} fx_session_event;

typedef struct fx_session_server_config {
    uint64_t protocol;     /* what game, and what version: one of another never joins */
    uint16_t max_clients;  /* 16 */
    fx_session_connection_config connection;
    const uint8_t *secret_key; /* 32 bytes kept from run to run, or NULL for one of this run's */
    uint32_t max_handshakes_per_second; /* 200 */
    const char *name;      /* what a LAN search is answered with: NULL for no answer */
    const char *info;      /* anything more: the map, the mode */
    uint32_t max_datagrams_per_update;  /* 4096 */
} fx_session_server_config;

typedef struct fx_session_server fx_session_server;
FX_SESSION_API void fx_session_server_config_default(fx_session_server_config *config, uint64_t protocol);
FX_SESSION_API fx_session_server *fx_session_server_create(fx_session_transport transport, const fx_session_server_config *config);
/* Frees what the server holds. Its clients are not told: close first. */
FX_SESSION_API void fx_session_server_destroy(fx_session_server *s);
/* Every client told the server is closing, and let go. */
FX_SESSION_API void fx_session_server_close(fx_session_server *s, uint64_t now);
/* What a LAN search is answered with from now on: cut to 64 bytes each. */
FX_SESSION_API void fx_session_server_describe(fx_session_server *s, const char *name, const char *info);
FX_SESSION_API void fx_session_server_public_key(const fx_session_server *s, uint8_t out[32]);
FX_SESSION_API uint16_t fx_session_server_clients(const fx_session_server *s);
FX_SESSION_API bool fx_session_server_address_of(const fx_session_server *s, uint16_t client, fx_session_address *out);
FX_SESSION_API bool fx_session_server_stats(const fx_session_server *s, uint16_t client, fx_session_stats *out);
/* Datagrams that made no sense, or came at a cost not paid. */
FX_SESSION_API uint64_t fx_session_server_refused(const fx_session_server *s);
FX_SESSION_API fx_session_error fx_session_server_send(fx_session_server *s, uint16_t client, fx_session_channel channel, const void *data, size_t len);
/* data to every client; one whose queue is full misses it. */
FX_SESSION_API void fx_session_server_broadcast(fx_session_server *s, fx_session_channel channel, const void *data, size_t len);
FX_SESSION_API void fx_session_server_kick(fx_session_server *s, uint64_t now, uint16_t client);
/* What came taken, what waits sent, the silent let go. */
FX_SESSION_API void fx_session_server_update(fx_session_server *s, uint64_t now);
/* What happened since: joinings and goings first, then each client's messages. */
FX_SESSION_API bool fx_session_server_next(fx_session_server *s, fx_session_event *out);

typedef enum fx_session_client_state {
    FX_SESSION_CLIENT_DISCONNECTED,
    FX_SESSION_CLIENT_REQUESTING,
    FX_SESSION_CLIENT_RESPONDING,
    FX_SESSION_CLIENT_CONNECTED,
} fx_session_client_state;

typedef struct fx_session_client_config {
    uint64_t protocol;
    fx_session_connection_config connection;
    const uint8_t *server_key;  /* the server's public key if known: another is refused */
    uint64_t join_timeout_ns;   /* 5 s */
    uint64_t resend_ns;         /* a handshake packet again while unanswered; 100 ms */
} fx_session_client_config;

typedef struct fx_session_client fx_session_client;
FX_SESSION_API void fx_session_client_config_default(fx_session_client_config *config, uint64_t protocol);
FX_SESSION_API fx_session_client *fx_session_client_create(fx_session_transport transport, const fx_session_client_config *config);
FX_SESSION_API void fx_session_client_destroy(fx_session_client *c);
/* The server's key to insist on from the next connect; NULL for any. */
FX_SESSION_API void fx_session_client_set_server_key(fx_session_client *c, const uint8_t *key);
/* Joining the server at address, saying hello (at most 256 bytes). A session
 * there was is left first. */
FX_SESSION_API fx_session_error fx_session_client_connect(fx_session_client *c, uint64_t now, const fx_session_address *address, const void *hello, size_t len);
/* Off the server, and the server told. */
FX_SESSION_API void fx_session_client_disconnect(fx_session_client *c, uint64_t now);
FX_SESSION_API fx_session_error fx_session_client_send(fx_session_client *c, fx_session_channel channel, const void *data, size_t len);
FX_SESSION_API void fx_session_client_update(fx_session_client *c, uint64_t now);
FX_SESSION_API bool fx_session_client_next(fx_session_client *c, fx_session_event *out);
FX_SESSION_API fx_session_client_state fx_session_client_get_state(const fx_session_client *c);
/* The slot the server took this client into. */
FX_SESSION_API uint16_t fx_session_client_slot(const fx_session_client *c);
FX_SESSION_API bool fx_session_client_stats(const fx_session_client *c, fx_session_stats *out);

/* --- Finding servers -------------------------------------------------------- */

#define FX_SESSION_MAX_TEXT 64

typedef struct fx_session_found {
    fx_session_address address; /* on a LAN; unused for one a rendezvous listed */
    uint64_t id;                /* the rendezvous's id; 0 on a LAN */
    uint64_t ping_ns;           /* from the query to the answer, on a LAN */
    uint16_t players, most;
    char name[FX_SESSION_MAX_TEXT + 1]; /* ended with a 0 */
    char info[FX_SESSION_MAX_TEXT + 1];
} fx_session_found;

/* Finds the servers of a LAN: a query to the broadcast address (on a socket
 * allowed to broadcast) or to any, each server's answer kept once. */
typedef struct fx_session_browser fx_session_browser;
FX_SESSION_API fx_session_browser *fx_session_browser_create(fx_session_transport transport, uint64_t protocol);
FX_SESSION_API void fx_session_browser_destroy(fx_session_browser *b);
/* A new search: what was found before is forgotten. */
FX_SESSION_API void fx_session_browser_search(fx_session_browser *b, uint64_t now, const fx_session_address *to);
/* The same search asked of one more address. */
FX_SESSION_API void fx_session_browser_ask(fx_session_browser *b, const fx_session_address *to);
FX_SESSION_API void fx_session_browser_update(fx_session_browser *b, uint64_t now);
FX_SESSION_API size_t fx_session_browser_count(const fx_session_browser *b);
FX_SESSION_API const fx_session_found *fx_session_browser_found(const fx_session_browser *b, size_t index);

/* --- Across the internet ------------------------------------------------------ */

typedef struct fx_session_nat_config {
    uint64_t register_every_ns; /* 10 s */
    uint8_t pings;              /* datagrams a server sends to open its NAT to a player: 5 */
    uint64_t ping_every_ns;     /* 100 ms */
    uint64_t ask_every_ns;      /* an unanswered introduction asked again: 500 ms */
} fx_session_nat_config;

/* A game's way through NATs, by a rendezvous server: a transport over its
 * socket's that a server or a client is given in its place. */
typedef struct fx_session_nat fx_session_nat;
FX_SESSION_API fx_session_nat_config fx_session_nat_config_default(void);
FX_SESSION_API fx_session_nat *fx_session_nat_create(fx_session_transport inner, const fx_session_address *rendezvous, uint64_t protocol, const fx_session_nat_config *config, uint64_t seed);
FX_SESSION_API void fx_session_nat_destroy(fx_session_nat *n);
FX_SESSION_API fx_session_transport fx_session_nat_transport(fx_session_nat *n);
/* A server's: listed from now on as name with info and its players, said
 * again whenever they change and every while; unregister stops saying so. */
FX_SESSION_API void fx_session_nat_register(fx_session_nat *n, uint64_t now, const char *name, const char *info, uint16_t players, uint16_t most);
FX_SESSION_API void fx_session_nat_unregister(fx_session_nat *n);
/* The id the rendezvous knows the server by, and the address the world sees
 * it at: false until it answers. */
FX_SESSION_API bool fx_session_nat_id(const fx_session_nat *n, uint64_t *id, fx_session_address *public_address);
/* A player's: the game's servers asked for, then found. */
FX_SESSION_API void fx_session_nat_search(fx_session_nat *n);
FX_SESSION_API size_t fx_session_nat_count(const fx_session_nat *n);
FX_SESSION_API const fx_session_found *fx_session_nat_found(const fx_session_nat *n, size_t index);
/* Introduced to server id: direct gives its address once the rendezvous says
 * it; gone, whether there is no such server. */
FX_SESSION_API void fx_session_nat_introduce(fx_session_nat *n, uint64_t now, uint64_t id);
FX_SESSION_API bool fx_session_nat_direct(const fx_session_nat *n, fx_session_address *out);
FX_SESSION_API bool fx_session_nat_gone(const fx_session_nat *n);
FX_SESSION_API void fx_session_nat_update(fx_session_nat *n, uint64_t now);
/* The address server id is joined at through the rendezvous, where no NAT
 * opens: sealed end to end as ever. */
FX_SESSION_API fx_session_address fx_session_relayed(uint64_t id);
FX_SESSION_API bool fx_session_is_relayed(const fx_session_address *address);

typedef struct fx_session_rendezvous_config {
    uint64_t server_ttl_ns;  /* a server not heard of forgotten: 30 s */
    uint64_t link_ttl_ns;    /* a relayed link unused forgotten: 60 s */
    uint32_t max_servers, max_links;      /* 4096 each */
    uint64_t max_relay_bytes_per_second;  /* each way, a player: 512 KiB */
    uint32_t page;           /* servers in one answer: 12 */
} fx_session_rendezvous_config;

/* A rendezvous server, for a machine the internet reaches. */
typedef struct fx_session_rendezvous fx_session_rendezvous;
FX_SESSION_API fx_session_rendezvous_config fx_session_rendezvous_config_default(void);
FX_SESSION_API fx_session_rendezvous *fx_session_rendezvous_create(fx_session_transport transport, const fx_session_rendezvous_config *config, uint64_t seed);
FX_SESSION_API void fx_session_rendezvous_destroy(fx_session_rendezvous *r);
FX_SESSION_API void fx_session_rendezvous_update(fx_session_rendezvous *r, uint64_t now);
/* Servers kept (of protocol; 0 for all), links kept, datagrams carried and dropped. */
FX_SESSION_API size_t fx_session_rendezvous_servers(const fx_session_rendezvous *r, uint64_t protocol);
FX_SESSION_API size_t fx_session_rendezvous_links(const fx_session_rendezvous *r);
FX_SESSION_API uint64_t fx_session_rendezvous_relayed(const fx_session_rendezvous *r);
FX_SESSION_API uint64_t fx_session_rendezvous_dropped(const fx_session_rendezvous *r);

#ifdef __cplusplus
}
#endif

#endif
