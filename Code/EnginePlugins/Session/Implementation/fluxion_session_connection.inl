/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* One end of a session once its keys are agreed: messages in, datagrams out,
 * and back.
 *
 * What waits to go is gathered into as few datagrams as it fits in, each
 * carrying the acknowledgement of the last 33 that came; a reliable message
 * goes again until a datagram carrying it is acknowledged. A budget of bytes a
 * second holds the sending back: what is unreliable and over it is let go,
 * what is reliable waits.
 *
 * The datagrams, by their first byte:
 *   request   [1][protocol u64][client key 32][zeros to 256]
 *   challenge [2][protocol u64][server key 32][cookie 16]
 *   response  [3][protocol u64][client key 32][cookie 16][sealed hello, number 0]
 *   denied    [4][packet number u64][sealed reason]
 *   data      [5][packet number u64][sealed ack and messages]
 *   query     [6][protocol u64][nonce u64][zeros to 160]
 *   answer    [7][protocol u64][nonce u64][players u16][most u16][name][info]
 * What asks is never smaller than what answers it. */

enum {
    KIND_REQUEST = 1,
    KIND_CHALLENGE = 2,
    KIND_RESPONSE = 3,
    KIND_DENIED = 4,
    KIND_DATA = 5,
    KIND_QUERY = 6,
    KIND_ANSWER = 7,
    REQUEST_SIZE = 256,
    CHALLENGE_SIZE = 1 + 8 + 32 + 16,
    RESPONSE_HEAD = 1 + 8 + 32 + 16,
    QUERY_SIZE = 160,
    SEALED_OVERHEAD = FX_SESSION_SEALED_OVERHEAD,
    ACK_SIZE = 1 + 2 + 4,    /* flags, the newest number acknowledged and the 32 before */
    MESSAGE_HEAD = 1 + 2 + 2 + 2, /* kind, id, piece, length: at most */
    MAX_PLAIN = FX_SESSION_MAX_DATAGRAM - SEALED_OVERHEAD,
    MAX_PIECE = MAX_PLAIN - ACK_SIZE - MESSAGE_HEAD,
    WINDOW = 256, /* reliable messages on their way, and packets remembered */
    MAX_IDS = 32, /* reliable messages one packet carries at most */
    CONTROL = 3,  /* the channel the ends speak on to each other */
    CONTROL_ACCEPTED = 1,
    CONTROL_DISCONNECT = 2,
    NO_NUMBER = 0xffffffffu,
    REPLAY_SIZE = 256,
};

_Static_assert(MAX_PIECE == FX_SESSION_MAX_PIECE, "the header's largest piece");

/* What sealed packets vouch for besides what they hide: their kind and the
 * protocol, so a packet of another game, or another kind, never opens. */
static FX_ALWAYS_INLINE void associated(uint8_t ad[9], uint8_t kind, uint64_t protocol) {
    ad[0] = kind;
    store64(ad + 1, protocol);
}

/* plain sealed as a packet of kind numbered number, into out: its length. */
static size_t seal_packet(uint8_t *out, uint8_t kind, uint64_t protocol, uint64_t number, const uint8_t *plain, size_t len, const uint8_t key[32]) {
    uint8_t ad[9];
    associated(ad, kind, protocol);
    out[0] = kind;
    store64(out + 1, number);
    fx_session_seal(out + 9, plain, len, ad, 9, number, key);
    return 9 + len + FX_SESSION_TAG_LENGTH;
}

static FX_ALWAYS_INLINE bool newer(uint16_t a, uint16_t b) {
    return (a > b && a - b <= 32768) || (a < b && b - a > 32768);
}

typedef struct sent_record {
    uint64_t time;
    bool acked;
    uint8_t count;
    uint16_t ids[MAX_IDS];
} sent_record;

/* A reliable piece: its bytes inside a block the whole message shares, freed
 * when its last piece is acknowledged. */
typedef struct outgoing {
    uint8_t *data;
    uint32_t *refs;
    uint16_t len;
    uint8_t index, pieces; /* pieces 0 for a whole message */
    bool sent;
    uint64_t sent_at;
} outgoing;

typedef struct incoming {
    uint8_t *data;
    uint16_t len;
    uint8_t index, pieces;
} incoming;

typedef struct held {
    uint8_t *data;
    uint32_t len;
    uint8_t channel;
    bool owned; /* its own allocation, not the inbox's chunks */
} held;

typedef struct chunk {
    struct chunk *next;
    size_t used, cap;
    uint8_t bytes[];
} chunk;

#define CHUNK_SIZE (64 * 1024)

struct fx_session_connection {
    fx_session_connection_config config;
    uint64_t protocol;
    fx_session_keys keys;
    fx_session_stats stats;

    uint64_t number; /* the next packet's */
    uint64_t replay_newest;
    uint64_t replay_seen[REPLAY_SIZE];

    bool got_any, ack_due, rtt_measured, broken;
    uint16_t got_newest;
    uint32_t got_bits;

    uint32_t sent_numbers[WINDOW];
    sent_record sent[WINDOW];

    uint16_t next_id, oldest;
    uint32_t out_numbers[WINDOW];
    outgoing out[WINDOW];
    struct { outgoing *items; size_t len, cap; } backlog;
    size_t backlog_at;
    size_t queued;

    uint16_t expected;
    uint32_t in_numbers[WINDOW];
    incoming in[WINDOW];
    struct { uint8_t *items; size_t len, cap; } assembling;
    uint8_t assembling_next;

    uint16_t sequenced_next, sequenced_newest;
    bool sequenced_any;

    /* Unreliable and sequenced messages, framed, waiting for this flush. */
    struct { uint8_t *items; size_t len, cap; } pending;
    struct { uint32_t *items; size_t len, cap; } pending_ends;

    struct { held *items; size_t len, cap; } inbox;
    size_t inbox_at;
    chunk *chunks, *chunk_at;

    int announce;  /* the slot this end tells the client, until it is heard: -1 none */
    int accepted;  /* the slot the server said: -1 none */
    int said_gone; /* why the other end said it went: 0 none */

    double tokens, rtt_ns;
    float loss;
    uint64_t refilled, last_received, last_sent;
};

fx_session_connection_config fx_session_connection_config_default(void) {
    return (fx_session_connection_config){256 * 1024, 10 * NS_PER_S, 100 * NS_PER_MS, 64 * 1024, 1024 * 1024};
}

static double burst_of(const fx_session_connection_config *c) {
    return MAX((double)c->rate / 10.0, 4.0 * FX_SESSION_MAX_DATAGRAM);
}

static void replay_take(fx_session_connection *c, uint64_t number) {
    if (number > c->replay_newest) c->replay_newest = number;
    c->replay_seen[number % REPLAY_SIZE] = number;
}

static bool replay_fresh(const fx_session_connection *c, uint64_t number) {
    if (number + REPLAY_SIZE <= c->replay_newest) return false;
    return c->replay_seen[number % REPLAY_SIZE] != number;
}

static void connection_init(fx_session_connection *c, const fx_session_connection_config *config, uint64_t protocol, const fx_session_keys *keys, uint64_t now) {
    memset(c, 0, sizeof *c);
    c->config = config ? *config : fx_session_connection_config_default();
    if (c->config.max_message > 255u * MAX_PIECE) c->config.max_message = 255u * MAX_PIECE;
    c->protocol = protocol;
    c->keys = *keys;
    c->number = 1;
    memset(c->replay_seen, 0xff, sizeof c->replay_seen);
    memset(c->sent_numbers, 0xff, sizeof c->sent_numbers);
    memset(c->out_numbers, 0xff, sizeof c->out_numbers);
    memset(c->in_numbers, 0xff, sizeof c->in_numbers);
    c->rtt_ns = 100.0 * NS_PER_MS;
    c->tokens = burst_of(&c->config);
    c->refilled = now, c->last_received = now;
    c->announce = c->accepted = -1;
    /* Number 0 each way was the handshake's. */
    replay_take(c, 0);
}

fx_session_connection *fx_session_connection_create(const fx_session_connection_config *config, uint64_t protocol, const fx_session_keys *keys, uint64_t now) {
    fx_session_connection *c = malloc(sizeof *c);
    if (c) connection_init(c, config, protocol, keys, now);
    return c;
}

static void piece_free(outgoing *o) {
    if (--*o->refs == 0) free(o->refs);
}

static void inbox_reset(fx_session_connection *c) {
    for (size_t i = 0; i < c->inbox.len; i++) {
        if (c->inbox.items[i].owned) free(c->inbox.items[i].data);
    }
    c->inbox.len = c->inbox_at = 0;
    for (chunk *k = c->chunks; k; k = k->next) k->used = 0;
    c->chunk_at = c->chunks;
}

void fx_session_connection_destroy(fx_session_connection *c) {
    if (!c) return;
    for (uint16_t id = c->oldest; id != c->next_id; id++) {
        if (c->out_numbers[id % WINDOW] == id) piece_free(&c->out[id % WINDOW]);
    }
    for (size_t i = c->backlog_at; i < c->backlog.len; i++) piece_free(&c->backlog.items[i]);
    for (unsigned i = 0; i < WINDOW; i++) {
        if (c->in_numbers[i] != NO_NUMBER) free(c->in[i].data);
    }
    inbox_reset(c);
    for (chunk *k = c->chunks, *next; k; k = next) next = k->next, free(k);
    free(c->backlog.items), free(c->assembling.items), free(c->pending.items), free(c->pending_ends.items), free(c->inbox.items);
    wipe(&c->keys, sizeof c->keys);
    free(c);
}

/* --- Sending ---------------------------------------------------------------------- */

/* A message's header into head: kind, id, piece and length. */
static size_t frame(uint8_t *head, uint8_t kind, bool has_id, uint16_t id, bool in_pieces, uint8_t index, uint8_t pieces, size_t len) {
    size_t at = 1;
    head[0] = kind | (uint8_t)(in_pieces << 2);
    if (has_id) store16(head + at, id), at += 2;
    if (in_pieces) head[at] = index, head[at + 1] = pieces, at += 2;
    store16(head + at, (uint16_t)len);
    return at + 2;
}

/* Backlogged reliable messages into the window, as far as it has room. */
static void admit(fx_session_connection *c) {
    while (c->backlog_at < c->backlog.len && (uint16_t)(c->next_id - c->oldest) < WINDOW) {
        c->out_numbers[c->next_id % WINDOW] = c->next_id;
        c->out[c->next_id % WINDOW] = c->backlog.items[c->backlog_at++];
        c->next_id++;
    }
    if (c->backlog_at == c->backlog.len) c->backlog.len = c->backlog_at = 0;
}

fx_session_error fx_session_connection_send(fx_session_connection *c, fx_session_channel channel, const void *data, size_t len) {
    if (channel == FX_SESSION_UNRELIABLE || channel == FX_SESSION_SEQUENCED) {
        if (len > MAX_PIECE) return FX_SESSION_TOO_LARGE;
        if (!GROW(c->pending, c->pending.len + MESSAGE_HEAD + len) || !GROW(c->pending_ends, c->pending_ends.len + 1)) return FX_SESSION_OUT_OF_MEMORY;
        bool sequenced = channel == FX_SESSION_SEQUENCED;
        size_t at = c->pending.len;
        at += frame(c->pending.items + at, (uint8_t)channel, sequenced, c->sequenced_next, false, 0, 0, len);
        memcpy(c->pending.items + at, data, len);
        c->pending.len = at + len;
        c->pending_ends.items[c->pending_ends.len++] = (uint32_t)c->pending.len;
        if (sequenced) c->sequenced_next++;
        return FX_SESSION_OK;
    }
    if (channel != FX_SESSION_RELIABLE) return FX_SESSION_MALFORMED;
    if (len > c->config.max_message) return FX_SESSION_TOO_LARGE;
    if (c->queued + len > c->config.max_queued) return FX_SESSION_QUEUE_FULL;
    size_t pieces = len <= MAX_PIECE ? 1 : (len + MAX_PIECE - 1) / MAX_PIECE;
    if (!GROW(c->backlog, c->backlog.len + pieces)) return FX_SESSION_OUT_OF_MEMORY;
    uint32_t *block = malloc(sizeof(uint32_t) + (len ? len : 1));
    if (!block) return FX_SESSION_OUT_OF_MEMORY;
    *block = (uint32_t)pieces;
    uint8_t *bytes = (uint8_t *)(block + 1);
    memcpy(bytes, data, len);
    for (size_t i = 0; i < pieces; i++) {
        size_t from = i * MAX_PIECE, n = MIN(len - from, (size_t)MAX_PIECE);
        c->backlog.items[c->backlog.len++] = (outgoing){bytes + from, block, (uint16_t)n, (uint8_t)i, (uint8_t)(pieces == 1 ? 0 : pieces), false, 0};
    }
    c->queued += len;
    admit(c);
    return FX_SESSION_OK;
}

static size_t write_control(uint8_t *out, uint8_t kind, uint16_t value) {
    size_t n = frame(out, CONTROL, false, 0, false, 0, 0, 3);
    out[n] = kind;
    store16(out + n + 1, value);
    return n + 3;
}

static void lost_one(fx_session_connection *c, bool lost) {
    if (lost) c->stats.lost_packets++;
    c->loss = c->loss * 0.95f + (lost ? 0.05f : 0.0f);
}

void fx_session_connection_flush(fx_session_connection *c, uint64_t now, fx_session_transport out, const fx_session_address *to) {
    uint64_t elapsed = now > c->refilled ? now - c->refilled : 0;
    c->refilled = now;
    c->tokens = MIN(burst_of(&c->config), c->tokens + (double)elapsed * (double)c->config.rate / NS_PER_S);
    uint64_t resend_after = (uint64_t)MAX(c->rtt_ns * 1.5, 20.0 * NS_PER_MS);

    uint16_t scan = c->oldest;
    size_t pending_at = 0;
    uint8_t plain[MAX_PLAIN], sealed[FX_SESSION_MAX_DATAGRAM];
    for (int packets = 0; packets < 64; packets++) {
        size_t at = ACK_SIZE;
        sent_record record;
        record.time = now, record.acked = false, record.count = 0;
        bool carried = false;
        if (c->announce >= 0 && packets == 0) {
            at += write_control(plain + at, CONTROL_ACCEPTED, (uint16_t)c->announce);
            carried = true;
        }
        for (; scan != c->next_id && record.count < MAX_IDS; scan++) {
            if (c->out_numbers[scan % WINDOW] != scan) continue;
            outgoing *o = &c->out[scan % WINDOW];
            if (o->sent && now - MIN(now, o->sent_at) < resend_after) continue;
            uint8_t head[MESSAGE_HEAD];
            size_t h = frame(head, FX_SESSION_RELIABLE, true, scan, o->pieces > 0, o->index, o->pieces, o->len);
            if (at + h + o->len > MAX_PLAIN) break;
            memcpy(plain + at, head, h);
            memcpy(plain + at + h, o->data, o->len);
            at += h + o->len;
            o->sent = true, o->sent_at = now;
            record.ids[record.count++] = scan;
            carried = true;
        }
        while (pending_at < c->pending_ends.len) {
            size_t begin = pending_at ? c->pending_ends.items[pending_at - 1] : 0, end = c->pending_ends.items[pending_at];
            if (at + (end - begin) > MAX_PLAIN) break;
            memcpy(plain + at, c->pending.items + begin, end - begin);
            at += end - begin;
            pending_at++;
            carried = true;
        }
        if (!carried && !c->ack_due && now - MIN(now, c->last_sent) < c->config.keepalive_ns) break;
        if (c->tokens <= 0) break;

        plain[0] = c->got_any;
        store16(plain + 1, c->got_newest);
        store32(plain + 3, c->got_bits);
        uint64_t number = c->number++;
        uint16_t slot = (uint16_t)number % WINDOW;
        if (c->sent_numbers[slot] == (uint16_t)number && !c->sent[slot].acked) lost_one(c, true);
        c->sent_numbers[slot] = (uint16_t)number;
        c->sent[slot] = record;
        size_t len = seal_packet(sealed, KIND_DATA, c->protocol, number, plain, at, c->keys.send);
        out.send(out.self, to, sealed, len);
        c->tokens -= (double)len;
        c->stats.sent_packets++;
        c->stats.sent_bytes += len;
        c->ack_due = false;
        c->last_sent = now;
        if (!carried) break;
    }
    c->stats.dropped_messages += c->pending_ends.len - pending_at;
    c->pending.len = c->pending_ends.len = 0;
}

void fx_session_connection_say_gone(fx_session_connection *c, uint64_t now, fx_session_transport out, const fx_session_address *to, fx_session_reason reason) {
    uint8_t plain[ACK_SIZE + MESSAGE_HEAD + 3] = {0}, sealed[64];
    size_t len = ACK_SIZE + write_control(plain + ACK_SIZE, CONTROL_DISCONNECT, (uint16_t)reason);
    for (int i = 0; i < 3; i++) {
        size_t n = seal_packet(sealed, KIND_DATA, c->protocol, c->number++, plain, len, c->keys.send);
        out.send(out.self, to, sealed, n);
        c->stats.sent_packets++;
        c->stats.sent_bytes += n;
    }
    c->last_sent = now;
}

/* --- Receiving -------------------------------------------------------------------- */

static void acknowledged(fx_session_connection *c, uint64_t now, uint16_t n) {
    uint16_t slot = n % WINDOW;
    if (c->sent_numbers[slot] != n) return;
    sent_record *r = &c->sent[slot];
    if (r->acked) return;
    r->acked = true;
    double sample = (double)(now > r->time ? now - r->time : 0);
    c->rtt_ns = c->rtt_measured ? c->rtt_ns * 0.875 + sample * 0.125 : sample;
    c->rtt_measured = true;
    lost_one(c, false);
    for (int i = 0; i < r->count; i++) {
        uint16_t id = r->ids[i];
        if (c->out_numbers[id % WINDOW] != id) continue;
        outgoing *o = &c->out[id % WINDOW];
        c->queued -= o->len;
        piece_free(o);
        c->out_numbers[id % WINDOW] = NO_NUMBER;
    }
    while (c->oldest != c->next_id && c->out_numbers[c->oldest % WINDOW] != c->oldest) c->oldest++;
}

/* Room in the inbox's chunks for len bytes: they never move until the inbox
 * is empty again. */
static uint8_t *inbox_room(fx_session_connection *c, size_t len) {
    chunk *k = c->chunk_at;
    while (k && k->used + len > k->cap) {
        if (!k->next) break;
        k = k->next;
        c->chunk_at = k;
    }
    if (!k || k->used + len > k->cap) {
        size_t cap = MAX((size_t)CHUNK_SIZE, len);
        chunk *made = malloc(sizeof *made + cap);
        if (!made) return NULL;
        made->next = NULL, made->used = 0, made->cap = cap;
        if (k) {
            /* After the one in use, the rest of the chain after it. */
            made->next = k->next;
            k->next = made;
        } else {
            c->chunks = made;
        }
        c->chunk_at = k = made;
    }
    uint8_t *p = k->bytes + k->used;
    k->used += len;
    return p;
}

static fx_session_error keep(fx_session_connection *c, uint8_t channel, const uint8_t *data, size_t len) {
    if (!GROW(c->inbox, c->inbox.len + 1)) return FX_SESSION_OUT_OF_MEMORY;
    uint8_t *p = inbox_room(c, len ? len : 1);
    if (!p) return FX_SESSION_OUT_OF_MEMORY;
    memcpy(p, data, len);
    c->inbox.items[c->inbox.len++] = (held){p, (uint32_t)len, channel, false};
    return FX_SESSION_OK;
}

static fx_session_error keep_owned(fx_session_connection *c, uint8_t *data, size_t len) {
    if (!GROW(c->inbox, c->inbox.len + 1)) {
        free(data);
        return FX_SESSION_OUT_OF_MEMORY;
    }
    c->inbox.items[c->inbox.len++] = (held){data, (uint32_t)len, FX_SESSION_RELIABLE, true};
    return FX_SESSION_OK;
}

/* A reliable piece next in order: whole, kept; a piece, added to the one
 * being put together. */
static fx_session_error take_piece(fx_session_connection *c, const uint8_t *data, size_t len, uint8_t index, uint8_t pieces, uint8_t *owned) {
    if (pieces == 0) {
        if (c->assembling_next != 0) {
            free(owned);
            return FX_SESSION_MALFORMED;
        }
        if (owned) return keep_owned(c, owned, len);
        return keep(c, FX_SESSION_RELIABLE, data, len);
    }
    fx_session_error e = FX_SESSION_OK;
    if (index != c->assembling_next || c->assembling.len + len > c->config.max_message) e = FX_SESSION_MALFORMED;
    else if (!GROW(c->assembling, c->assembling.len + len)) e = FX_SESSION_OUT_OF_MEMORY;
    if (!e) {
        memcpy(c->assembling.items + c->assembling.len, data, len);
        c->assembling.len += len;
        c->assembling_next++;
    }
    free(owned);
    if (e || c->assembling_next != pieces) return e;
    size_t whole = c->assembling.len;
    c->assembling.len = 0, c->assembling_next = 0;
    if (whole <= 4096) return keep(c, FX_SESSION_RELIABLE, c->assembling.items, whole);
    uint8_t *copy = malloc(whole);
    if (!copy) return FX_SESSION_OUT_OF_MEMORY;
    memcpy(copy, c->assembling.items, whole);
    return keep_owned(c, copy, whole);
}

/* The reliable messages next in order, as far as they have come. */
static fx_session_error deliver(fx_session_connection *c) {
    while (c->in_numbers[c->expected % WINDOW] == c->expected) {
        incoming piece = c->in[c->expected % WINDOW];
        c->in_numbers[c->expected % WINDOW] = NO_NUMBER;
        c->expected++;
        fx_session_error e = take_piece(c, piece.data, piece.len, piece.index, piece.pieces, piece.data);
        if (e) return e;
    }
    return FX_SESSION_OK;
}

static fx_session_error read_messages(fx_session_connection *c, const uint8_t *m, size_t len) {
    size_t at = 0;
    while (at < len) {
        uint8_t head = m[at++];
        if (head >> 3) return FX_SESSION_MALFORMED;
        uint8_t kind = head & 3;
        bool in_pieces = head & 4;
        uint16_t id = 0;
        if (kind == 1 || kind == 2) {
            if (at + 2 > len) return FX_SESSION_MALFORMED;
            id = load16(m + at), at += 2;
        }
        uint8_t index = 0, pieces = 0;
        if (in_pieces) {
            if (kind != 2 || at + 2 > len) return FX_SESSION_MALFORMED;
            index = m[at], pieces = m[at + 1];
            if (pieces < 2 || index >= pieces) return FX_SESSION_MALFORMED;
            at += 2;
        }
        if (at + 2 > len) return FX_SESSION_MALFORMED;
        uint16_t n = load16(m + at);
        at += 2;
        if (at + n > len) return FX_SESSION_MALFORMED;
        const uint8_t *data = m + at;
        at += n;
        fx_session_error e = FX_SESSION_OK;
        switch (kind) {
        case 0: e = keep(c, FX_SESSION_UNRELIABLE, data, n); break;
        case 1:
            if (!c->sequenced_any || newer(id, c->sequenced_newest)) {
                c->sequenced_any = true, c->sequenced_newest = id;
                e = keep(c, FX_SESSION_SEQUENCED, data, n);
            }
            break;
        case 2:
            /* Only what the window can hold: older is had already. */
            if ((uint16_t)(id - c->expected) >= WINDOW || c->in_numbers[id % WINDOW] == id) break;
            if (id == c->expected) {
                /* Next in order, as most are: taken at once, never held. */
                c->expected++;
                e = take_piece(c, data, n, index, pieces, NULL);
                if (!e) e = deliver(c);
                break;
            }
            {
                uint8_t *copy = malloc(n ? n : 1);
                if (!copy) return FX_SESSION_OUT_OF_MEMORY;
                memcpy(copy, data, n);
                c->in_numbers[id % WINDOW] = id;
                c->in[id % WINDOW] = (incoming){copy, n, index, pieces};
            }
            break;
        case 3:
            if (n != 3) return FX_SESSION_MALFORMED;
            if (data[0] == CONTROL_ACCEPTED) c->accepted = load16(data + 1);
            else if (data[0] == CONTROL_DISCONNECT) c->said_gone = (uint8_t)load16(data + 1);
            else return FX_SESSION_MALFORMED;
            break;
        }
        if (e) return e;
    }
    return FX_SESSION_OK;
}

static fx_session_error receive(fx_session_connection *c, uint64_t now, const uint8_t *packet, size_t len) {
    if (len < SEALED_OVERHEAD + ACK_SIZE || packet[0] != KIND_DATA) return FX_SESSION_MALFORMED;
    uint64_t number = load64(packet + 1);
    if (!replay_fresh(c, number)) return FX_SESSION_REPLAYED;
    uint8_t plain[FX_SESSION_MAX_DATAGRAM], ad[9];
    associated(ad, KIND_DATA, c->protocol);
    if (fx_session_open(plain, packet + 9, len - 9, ad, 9, number, c->keys.receive)) return FX_SESSION_FORGED;
    size_t plain_len = len - SEALED_OVERHEAD;
    replay_take(c, number);
    c->last_received = now;
    c->stats.received_packets++;
    c->stats.received_bytes += len;
    /* The client was heard from: it knows its slot. */
    c->announce = -1;

    uint16_t n = (uint16_t)number;
    if (!c->got_any) {
        c->got_any = true, c->got_newest = n, c->got_bits = 0;
    } else if (newer(n, c->got_newest)) {
        uint16_t ahead = n - c->got_newest;
        c->got_bits = ahead > 32 ? 0 : ahead == 32 ? 1u << 31 : (c->got_bits << ahead) | (1u << (ahead - 1));
        c->got_newest = n;
    } else {
        uint16_t behind = c->got_newest - n;
        if (behind >= 1 && behind <= 32) c->got_bits |= 1u << (behind - 1);
    }
    c->ack_due = true;

    if (plain[0] & 1) {
        uint16_t ack = load16(plain + 1);
        uint32_t bits = load32(plain + 3);
        acknowledged(c, now, ack);
        for (int i = 0; i < 32; i++) {
            if (bits & (1u << i)) acknowledged(c, now, (uint16_t)(ack - i - 1));
        }
        admit(c);
    }
    fx_session_error e = read_messages(c, plain + ACK_SIZE, plain_len - ACK_SIZE);
    if (e) c->broken = true;
    return e;
}

fx_session_error fx_session_connection_receive(fx_session_connection *c, uint64_t now, const void *packet, size_t len) {
    fx_session_error e = receive(c, now, packet, len);
    if (e) c->stats.refused_packets++;
    return e;
}

bool fx_session_connection_next(fx_session_connection *c, fx_session_message *out) {
    if (c->inbox_at == c->inbox.len) {
        if (c->inbox.len) inbox_reset(c);
        return false;
    }
    if (c->inbox_at && c->inbox.items[c->inbox_at - 1].owned) {
        /* The one given before, let go now. */
        free(c->inbox.items[c->inbox_at - 1].data);
        c->inbox.items[c->inbox_at - 1].owned = false;
    }
    held *h = &c->inbox.items[c->inbox_at++];
    out->channel = (fx_session_channel)h->channel;
    out->data = h->data;
    out->len = h->len;
    return true;
}

bool fx_session_connection_timed_out(const fx_session_connection *c, uint64_t now) {
    return (now > c->last_received ? now - c->last_received : 0) > c->config.timeout_ns;
}

int fx_session_connection_said_gone(const fx_session_connection *c) {
    return c->said_gone;
}

bool fx_session_connection_broken(const fx_session_connection *c) {
    return c->broken;
}

void fx_session_connection_clear_broken(fx_session_connection *c) {
    c->broken = false;
}

void fx_session_connection_stats(const fx_session_connection *c, fx_session_stats *out) {
    *out = c->stats;
    out->rtt_ns = c->rtt_ns;
    out->loss = c->loss;
    out->queued = (uint32_t)c->queued;
}
