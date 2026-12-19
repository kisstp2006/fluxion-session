/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Finding servers: on a LAN by a query anyone answers, and across the
 * internet by a rendezvous server, which the servers of a game tell they are
 * there, which introduces players to them, and which carries the sessions no
 * NAT lets through - sealed end to end, so it carries what it cannot read.
 *
 *   register     [65][protocol u64][players u16][most u16][name n u8][name][info n u8][info]
 *   registered   [66][id u64][the address it is seen at, 18]
 *   list         [67][protocol u64][nonce u64][page u16][zeros to 1000]
 *   listed       [68][nonce u64][page u16][total u16][count u8] then each:
 *                [id u64][players u16][most u16][name n u8][name][info n u8][info]
 *   introduce    [69][id u64][nonce u64][zeros to 64]
 *   peer         [70][nonce u64][id u64][the server's address, 18]
 *   punch        [71][the player's address, 18]
 *   ping         [72][zeros to 8]
 *   to_server    [73][id u64][a session's datagram]
 *   from_client  [74][token u64][a session's datagram]
 *   to_client    [75][token u64][a session's datagram]
 *   from_server  [76][id u64][a session's datagram]
 *   unknown      [77][id u64]
 *
 * What asks is never smaller than what answers it. */

enum {
    RV_REGISTER = 65,
    RV_REGISTERED,
    RV_LIST,
    RV_LISTED,
    RV_INTRODUCE,
    RV_PEER,
    RV_PUNCH,
    RV_PING,
    RV_TO_SERVER,
    RV_FROM_CLIENT,
    RV_TO_CLIENT,
    RV_FROM_SERVER,
    RV_UNKNOWN,
    RV_LIST_SIZE = 1000,
    RV_INTRODUCE_SIZE = 64,
    RV_PING_SIZE = 9,
    RV_RELAY_HEAD = 9,
    RV_MAX_DATAGRAM = FX_SESSION_MAX_DATAGRAM + RV_RELAY_HEAD,
};

static int rv_kind(const uint8_t *data, size_t len) {
    return len && data[0] >= RV_REGISTER && data[0] <= RV_UNKNOWN ? data[0] : 0;
}

static void put_address(uint8_t *out, const fx_session_address *a) {
    memcpy(out, a->ip, 16);
    store16(out + 16, a->port);
}

static fx_session_address get_address(const uint8_t *in) {
    fx_session_address a;
    memcpy(a.ip, in, 16);
    a.port = load16(in + 16);
    return a;
}

/* A name or an info line, cut to 64 bytes, its length first. */
static size_t put_text(uint8_t *out, const uint8_t *text, size_t len) {
    out[0] = (uint8_t)len;
    memcpy(out + 1, text, len);
    return 1 + len;
}

/* The text at in: its bytes taken, 0 for one cut short. */
static size_t get_text(const uint8_t *in, size_t len) {
    if (!len || in[0] > FX_SESSION_MAX_TEXT || len < 1u + in[0]) return 0;
    return 1u + in[0];
}

static void text_into(char out[FX_SESSION_MAX_TEXT + 1], const uint8_t *text, size_t len) {
    memcpy(out, text, len);
    out[len] = 0;
}

/* Not one of the internet's: fd00::/8, which no one routes, with whose it is
 * in it - a server by its id (side 1) or a player by its token (2). */
static fx_session_address relayed_address(uint8_t side, uint64_t value) {
    fx_session_address a = {{0}, 1};
    a.ip[0] = 0xfd, a.ip[2] = side;
    store64(a.ip + 8, __builtin_bswap64(value));
    return a;
}

static bool relayed_of(const fx_session_address *a, uint8_t *side, uint64_t *value) {
    if (a->ip[0] != 0xfd || a->ip[1] != 0 || a->port != 1 || (a->ip[2] != 1 && a->ip[2] != 2)) return false;
    *side = a->ip[2];
    *value = __builtin_bswap64(load64(a->ip + 8));
    return true;
}

fx_session_address fx_session_relayed(uint64_t id) {
    return relayed_address(1, id);
}

bool fx_session_is_relayed(const fx_session_address *address) {
    uint8_t side;
    uint64_t value;
    return relayed_of(address, &side, &value);
}

/* --- A LAN's servers --------------------------------------------------------------- */

struct fx_session_browser {
    fx_session_transport transport;
    uint64_t protocol, nonce, asked;
    struct { fx_session_found *items; size_t len, cap; } found;
    size_t most;
};

fx_session_browser *fx_session_browser_create(fx_session_transport transport, uint64_t protocol) {
    fx_session_browser *b = calloc(1, sizeof *b);
    if (!b) return NULL;
    b->transport = transport, b->protocol = protocol, b->most = 64;
    return b;
}

void fx_session_browser_destroy(fx_session_browser *b) {
    if (!b) return;
    free(b->found.items);
    free(b);
}

void fx_session_browser_ask(fx_session_browser *b, const fx_session_address *to) {
    uint8_t out[QUERY_SIZE] = {0};
    out[0] = KIND_QUERY;
    store64(out + 1, b->protocol);
    store64(out + 9, b->nonce);
    b->transport.send(b->transport.self, to, out, sizeof out);
}

void fx_session_browser_search(fx_session_browser *b, uint64_t now, const fx_session_address *to) {
    fx_session_random(&b->nonce, sizeof b->nonce);
    b->asked = now;
    b->found.len = 0;
    fx_session_browser_ask(b, to);
}

static void browser_take(fx_session_browser *b, uint64_t now, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len < 23 || len > QUERY_SIZE || data[0] != KIND_ANSWER) return;
    if (load64(data + 1) != b->protocol || load64(data + 9) != b->nonce) return;
    fx_session_found f;
    memset(&f, 0, sizeof f);
    f.address = *from;
    f.players = load16(data + 17), f.most = load16(data + 19);
    f.ping_ns = now - MIN(now, b->asked);
    size_t name_len = data[21], at = 22;
    if (name_len > FX_SESSION_MAX_TEXT || at + name_len + 1 > len) return;
    text_into(f.name, data + at, name_len);
    at += name_len;
    size_t info_len = data[at++];
    if (info_len > FX_SESSION_MAX_TEXT || at + info_len != len) return;
    text_into(f.info, data + at, info_len);
    for (size_t i = 0; i < b->found.len; i++) {
        if (SAME(&b->found.items[i].address, from)) {
            b->found.items[i] = f;
            return;
        }
    }
    if (b->found.len >= b->most || !GROW(b->found, b->found.len + 1)) return;
    b->found.items[b->found.len++] = f;
}

void fx_session_browser_update(fx_session_browser *b, uint64_t now) {
    uint8_t buffer[FX_SESSION_MAX_DATAGRAM + 1];
    for (int taken = 0; taken < 1024; taken++) {
        fx_session_address from;
        int n = b->transport.receive(b->transport.self, &from, buffer, sizeof buffer);
        if (n < 0) break;
        browser_take(b, now, &from, buffer, (size_t)n);
    }
}

size_t fx_session_browser_count(const fx_session_browser *b) {
    return b->found.len;
}

const fx_session_found *fx_session_browser_found(const fx_session_browser *b, size_t index) {
    return index < b->found.len ? &b->found.items[index] : NULL;
}

/* --- A game's way through NATs ------------------------------------------------------ */

typedef struct opening {
    fx_session_address to;
    uint8_t left;
    uint64_t next;
} opening;

struct fx_session_nat {
    fx_session_transport inner;
    fx_session_address rendezvous;
    uint64_t protocol;
    fx_session_nat_config config;
    prng random;
    /* A server's. */
    bool registering, has_id;
    uint16_t players, most;
    uint8_t name_len, info_len;
    uint8_t name[FX_SESSION_MAX_TEXT], info[FX_SESSION_MAX_TEXT];
    uint64_t registered_at, id;
    fx_session_address public_address;
    struct { opening *items; size_t len, cap; } openings;
    /* A player's. */
    uint64_t nonce, introducing, asked_at;
    uint16_t page;
    bool is_introducing, has_direct, gone;
    fx_session_address direct;
    struct { fx_session_found *items; size_t len, cap; } found;
};

fx_session_nat_config fx_session_nat_config_default(void) {
    return (fx_session_nat_config){10 * NS_PER_S, 5, 100 * NS_PER_MS, 500 * NS_PER_MS};
}

fx_session_nat *fx_session_nat_create(fx_session_transport inner, const fx_session_address *rendezvous, uint64_t protocol, const fx_session_nat_config *config, uint64_t seed) {
    fx_session_nat *n = calloc(1, sizeof *n);
    if (!n) return NULL;
    n->inner = inner, n->rendezvous = *rendezvous, n->protocol = protocol;
    n->config = config ? *config : fx_session_nat_config_default();
    prng_seed(&n->random, seed);
    return n;
}

void fx_session_nat_destroy(fx_session_nat *n) {
    if (!n) return;
    free(n->openings.items), free(n->found.items), free(n);
}

static void nat_say_there(fx_session_nat *n, uint64_t now) {
    n->registered_at = now;
    uint8_t out[1 + 8 + 4 + 2 * (1 + FX_SESSION_MAX_TEXT)];
    out[0] = RV_REGISTER;
    store64(out + 1, n->protocol);
    store16(out + 9, n->players);
    store16(out + 11, n->most);
    size_t at = 13;
    at += put_text(out + at, n->name, n->name_len);
    at += put_text(out + at, n->info, n->info_len);
    n->inner.send(n->inner.self, &n->rendezvous, out, at);
}

void fx_session_nat_register(fx_session_nat *n, uint64_t now, const char *name, const char *info, uint16_t players, uint16_t most) {
    size_t name_len = MIN(name ? strlen(name) : 0, (size_t)FX_SESSION_MAX_TEXT), info_len = MIN(info ? strlen(info) : 0, (size_t)FX_SESSION_MAX_TEXT);
    bool changed = !n->registering || players != n->players || most != n->most || name_len != n->name_len || info_len != n->info_len ||
                   (name_len && memcmp(name, n->name, name_len)) || (info_len && memcmp(info, n->info, info_len));
    n->registering = true;
    n->players = players, n->most = most;
    n->name_len = (uint8_t)name_len, n->info_len = (uint8_t)info_len;
    memcpy(n->name, name ? name : "", name_len);
    memcpy(n->info, info ? info : "", info_len);
    if (changed) nat_say_there(n, now);
}

void fx_session_nat_unregister(fx_session_nat *n) {
    n->registering = false;
}

bool fx_session_nat_id(const fx_session_nat *n, uint64_t *id, fx_session_address *public_address) {
    if (!n->has_id) return false;
    if (id) *id = n->id;
    if (public_address) *public_address = n->public_address;
    return true;
}

static void nat_ask_page(fx_session_nat *n, uint16_t page) {
    uint8_t out[RV_LIST_SIZE] = {0};
    out[0] = RV_LIST;
    store64(out + 1, n->protocol);
    store64(out + 9, n->nonce);
    store16(out + 17, page);
    n->inner.send(n->inner.self, &n->rendezvous, out, sizeof out);
}

void fx_session_nat_search(fx_session_nat *n) {
    n->found.len = 0;
    n->nonce = prng_next(&n->random);
    n->page = 0;
    nat_ask_page(n, 0);
}

size_t fx_session_nat_count(const fx_session_nat *n) {
    return n->found.len;
}

const fx_session_found *fx_session_nat_found(const fx_session_nat *n, size_t index) {
    return index < n->found.len ? &n->found.items[index] : NULL;
}

static void nat_ask(fx_session_nat *n, uint64_t now) {
    if (!n->is_introducing) return;
    n->asked_at = now;
    uint8_t out[RV_INTRODUCE_SIZE] = {0};
    out[0] = RV_INTRODUCE;
    store64(out + 1, n->introducing);
    store64(out + 9, n->nonce);
    n->inner.send(n->inner.self, &n->rendezvous, out, sizeof out);
}

void fx_session_nat_introduce(fx_session_nat *n, uint64_t now, uint64_t id) {
    n->is_introducing = true, n->introducing = id;
    n->has_direct = false, n->gone = false;
    n->nonce = prng_next(&n->random);
    nat_ask(n, now);
}

bool fx_session_nat_direct(const fx_session_nat *n, fx_session_address *out) {
    if (n->has_direct && out) *out = n->direct;
    return n->has_direct;
}

bool fx_session_nat_gone(const fx_session_nat *n) {
    return n->gone;
}

static void nat_ping(fx_session_nat *n, const fx_session_address *to) {
    uint8_t out[RV_PING_SIZE] = {RV_PING};
    n->inner.send(n->inner.self, to, out, sizeof out);
}

void fx_session_nat_update(fx_session_nat *n, uint64_t now) {
    if (n->registering && now - MIN(now, n->registered_at) >= n->config.register_every_ns) nat_say_there(n, now);
    if (n->is_introducing && !n->has_direct && !n->gone && now - MIN(now, n->asked_at) >= n->config.ask_every_ns) nat_ask(n, now);
    for (size_t i = 0; i < n->openings.len;) {
        opening *o = &n->openings.items[i];
        if (now >= o->next && o->left > 0) {
            nat_ping(n, &o->to);
            o->left--;
            o->next = now + n->config.ping_every_ns;
        }
        if (!o->left) n->openings.items[i] = n->openings.items[--n->openings.len];
        else i++;
    }
}

static void nat_heard_list(fx_session_nat *n, const uint8_t *data, size_t len) {
    if (len < 14 || load64(data + 1) != n->nonce || load16(data + 9) != n->page) return;
    uint16_t total = load16(data + 11);
    uint8_t count = data[13];
    size_t at = 14;
    for (int i = 0; i < count; i++) {
        if (at + 12 > len) return;
        fx_session_found f;
        memset(&f, 0, sizeof f);
        f.id = load64(data + at), f.players = load16(data + at + 8), f.most = load16(data + at + 10);
        at += 12;
        size_t name = get_text(data + at, len - at);
        if (!name) return;
        text_into(f.name, data + at + 1, name - 1);
        at += name;
        size_t info = get_text(data + at, len - at);
        if (!info) return;
        text_into(f.info, data + at + 1, info - 1);
        at += info;
        if (!GROW(n->found, n->found.len + 1)) return;
        n->found.items[n->found.len++] = f;
    }
    /* The next page, while there is one. */
    if (n->found.len < total && count > 0) nat_ask_page(n, ++n->page);
}

/* What the rendezvous said: the server's id and public address, a page of
 * servers, an introduction, a player to open to, a server gone. */
static void nat_heard(fx_session_nat *n, int kind, const uint8_t *data, size_t len) {
    switch (kind) {
    case RV_REGISTERED:
        if (len != 1 + 8 + 18) return;
        n->id = load64(data + 1), n->public_address = get_address(data + 9), n->has_id = true;
        return;
    case RV_LISTED: nat_heard_list(n, data, len); return;
    case RV_PEER:
        if (len != 1 + 8 + 8 + 18 || load64(data + 1) != n->nonce || !n->is_introducing || load64(data + 9) != n->introducing) return;
        n->direct = get_address(data + 17), n->has_direct = true;
        return;
    case RV_PUNCH: {
        if (len != 1 + 18 || !n->registering || !n->config.pings) return;
        fx_session_address to = get_address(data + 1);
        for (size_t i = 0; i < n->openings.len; i++) {
            if (SAME(&n->openings.items[i].to, &to)) {
                n->openings.items[i].left = n->config.pings;
                return;
            }
        }
        if (n->openings.len >= 256) return;
        nat_ping(n, &to);
        if (GROW(n->openings, n->openings.len + 1)) n->openings.items[n->openings.len++] = (opening){to, n->config.pings, 0};
        return;
    }
    case RV_UNKNOWN:
        if (len == 9 && n->is_introducing && load64(data + 1) == n->introducing) n->gone = true;
        return;
    default: return;
    }
}

static void nat_send(void *self, const fx_session_address *to, const void *data, size_t len) {
    fx_session_nat *n = self;
    uint8_t side;
    uint64_t whose;
    if (!relayed_of(to, &side, &whose)) {
        n->inner.send(n->inner.self, to, data, len);
        return;
    }
    if (len > FX_SESSION_MAX_DATAGRAM) return;
    uint8_t out[RV_MAX_DATAGRAM];
    /* To a server joined through the rendezvous, or to a player it carries. */
    out[0] = side == 1 ? RV_TO_SERVER : RV_TO_CLIENT;
    store64(out + 1, whose);
    memcpy(out + 9, data, len);
    n->inner.send(n->inner.self, &n->rendezvous, out, 9 + len);
}

static int nat_receive(void *self, fx_session_address *from, void *buffer, size_t cap) {
    fx_session_nat *n = self;
    uint8_t own[RV_MAX_DATAGRAM + 1];
    for (int tries = 0; tries < 256; tries++) {
        int got = n->inner.receive(n->inner.self, from, own, sizeof own);
        if (got < 0) return -1;
        size_t len = (size_t)got;
        int kind = rv_kind(own, len);
        if (!kind) {
            /* A session's own. */
            size_t k = MIN(len, cap);
            memcpy(buffer, own, k);
            return (int)k;
        }
        /* A peer's opening datagram: done its work by coming. */
        if (kind == RV_PING) continue;
        /* Nothing else but the rendezvous's own word is taken. */
        if (!SAME(from, &n->rendezvous)) continue;
        if (kind == RV_FROM_CLIENT || kind == RV_FROM_SERVER) {
            if (len <= RV_RELAY_HEAD) continue;
            uint64_t value = load64(own + 1);
            size_t k = MIN(len - RV_RELAY_HEAD, cap);
            memcpy(buffer, own + 9, k);
            *from = relayed_address(kind == RV_FROM_SERVER ? 1 : 2, value);
            return (int)k;
        }
        nat_heard(n, kind, own, len);
    }
    return -1;
}

fx_session_transport fx_session_nat_transport(fx_session_nat *n) {
    return (fx_session_transport){n, nat_send, nat_receive};
}

/* --- The rendezvous server ----------------------------------------------------------- */

typedef struct rv_server {
    uint64_t id, protocol, seen;
    fx_session_address address;
    uint16_t players, most;
    uint8_t name_len, info_len;
    uint8_t name[FX_SESSION_MAX_TEXT], info[FX_SESSION_MAX_TEXT];
} rv_server;

/* A player's way through it to a server: by the player's address, and the
 * token the server knows them by. */
typedef struct rv_link {
    uint64_t token, server, seen;
    fx_session_address player;
    uint64_t up, down, second; /* bytes this second, each way, and when it began */
} rv_link;

struct fx_session_rendezvous {
    fx_session_transport transport;
    fx_session_rendezvous_config config;
    prng random;
    struct { rv_server *items; size_t len, cap; } servers;
    struct { rv_link *items; size_t len, cap; } links;
    uint64_t relayed, dropped;
};

fx_session_rendezvous_config fx_session_rendezvous_config_default(void) {
    return (fx_session_rendezvous_config){30 * NS_PER_S, 60 * NS_PER_S, 4096, 4096, 512 * 1024, 12};
}

fx_session_rendezvous *fx_session_rendezvous_create(fx_session_transport transport, const fx_session_rendezvous_config *config, uint64_t seed) {
    fx_session_rendezvous *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->transport = transport;
    r->config = config ? *config : fx_session_rendezvous_config_default();
    if (!r->config.page) r->config.page = 12;
    prng_seed(&r->random, seed);
    return r;
}

void fx_session_rendezvous_destroy(fx_session_rendezvous *r) {
    if (!r) return;
    free(r->servers.items), free(r->links.items), free(r);
}

size_t fx_session_rendezvous_servers(const fx_session_rendezvous *r, uint64_t protocol) {
    if (!protocol) return r->servers.len;
    size_t n = 0;
    for (size_t i = 0; i < r->servers.len; i++) n += r->servers.items[i].protocol == protocol;
    return n;
}

size_t fx_session_rendezvous_links(const fx_session_rendezvous *r) {
    return r->links.len;
}

uint64_t fx_session_rendezvous_relayed(const fx_session_rendezvous *r) {
    return r->relayed;
}

uint64_t fx_session_rendezvous_dropped(const fx_session_rendezvous *r) {
    return r->dropped;
}

static rv_server *rv_server_at(fx_session_rendezvous *r, const fx_session_address *a) {
    for (size_t i = 0; i < r->servers.len; i++) {
        if (SAME(&r->servers.items[i].address, a)) return &r->servers.items[i];
    }
    return NULL;
}

static rv_server *rv_server_by_id(fx_session_rendezvous *r, uint64_t id) {
    for (size_t i = 0; i < r->servers.len; i++) {
        if (r->servers.items[i].id == id) return &r->servers.items[i];
    }
    return NULL;
}

static rv_link *rv_link_by_token(fx_session_rendezvous *r, uint64_t token) {
    for (size_t i = 0; i < r->links.len; i++) {
        if (r->links.items[i].token == token) return &r->links.items[i];
    }
    return NULL;
}

static void rv_send(fx_session_rendezvous *r, const fx_session_address *to, const void *data, size_t len) {
    r->transport.send(r->transport.self, to, data, len);
}

static void rv_register(fx_session_rendezvous *r, uint64_t now, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len < 1 + 8 + 4 + 2) return (void)r->dropped++;
    size_t name = get_text(data + 13, len - 13);
    if (!name) return (void)r->dropped++;
    size_t info = get_text(data + 13 + name, len - 13 - name);
    if (!info) return (void)r->dropped++;
    rv_server *s = rv_server_at(r, from);
    if (!s) {
        if (r->servers.len >= r->config.max_servers || !GROW(r->servers, r->servers.len + 1)) return (void)r->dropped++;
        uint64_t id = 0;
        while (!id || rv_server_by_id(r, id)) id = prng_next(&r->random);
        s = &r->servers.items[r->servers.len++];
        memset(s, 0, sizeof *s);
        s->id = id, s->address = *from;
    }
    s->protocol = load64(data + 1), s->players = load16(data + 9), s->most = load16(data + 11);
    s->name_len = (uint8_t)(name - 1), s->info_len = (uint8_t)(info - 1);
    memcpy(s->name, data + 14, name - 1);
    memcpy(s->info, data + 13 + name + 1, info - 1);
    s->seen = now;
    uint8_t out[1 + 8 + 18];
    out[0] = RV_REGISTERED;
    store64(out + 1, s->id);
    put_address(out + 9, from);
    rv_send(r, from, out, sizeof out);
}

static void rv_list(fx_session_rendezvous *r, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len != RV_LIST_SIZE) return (void)r->dropped++;
    uint64_t protocol = load64(data + 1);
    uint16_t page = load16(data + 17);
    uint8_t out[RV_LIST_SIZE];
    out[0] = RV_LISTED;
    memcpy(out + 1, data + 9, 8);
    store16(out + 9, page);
    uint16_t total = 0;
    uint8_t count = 0;
    size_t at = 14;
    for (size_t i = 0; i < r->servers.len; i++) {
        rv_server *s = &r->servers.items[i];
        if (s->protocol != protocol) continue;
        uint16_t index = total++;
        if (index / r->config.page != page) continue;
        if (at + 14 + s->name_len + s->info_len > sizeof out) continue;
        store64(out + at, s->id), store16(out + at + 8, s->players), store16(out + at + 10, s->most);
        at += 12;
        at += put_text(out + at, s->name, s->name_len);
        at += put_text(out + at, s->info, s->info_len);
        count++;
    }
    store16(out + 11, total);
    out[13] = count;
    rv_send(r, from, out, at);
}

static void rv_unknown(fx_session_rendezvous *r, const fx_session_address *to, uint64_t id) {
    uint8_t out[9];
    out[0] = RV_UNKNOWN;
    store64(out + 1, id);
    rv_send(r, to, out, sizeof out);
}

static void rv_introduce(fx_session_rendezvous *r, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len != RV_INTRODUCE_SIZE) return (void)r->dropped++;
    uint64_t id = load64(data + 1);
    rv_server *s = rv_server_by_id(r, id);
    if (!s) return rv_unknown(r, from, id);
    /* The player told where the server is; the server, where the player is. */
    uint8_t peer[1 + 8 + 8 + 18], punch[1 + 18];
    peer[0] = RV_PEER;
    memcpy(peer + 1, data + 9, 8);
    store64(peer + 9, id);
    put_address(peer + 17, &s->address);
    rv_send(r, from, peer, sizeof peer);
    punch[0] = RV_PUNCH;
    put_address(punch + 1, from);
    rv_send(r, &s->address, punch, sizeof punch);
}

/* Whether link may carry bytes more this second, one way or the other. */
static bool rv_allowed(fx_session_rendezvous *r, uint64_t now, rv_link *link, size_t bytes, bool up) {
    if (now - MIN(now, link->second) >= NS_PER_S) link->second = now, link->up = link->down = 0;
    uint64_t *used = up ? &link->up : &link->down;
    if (*used + bytes > r->config.max_relay_bytes_per_second) return false;
    *used += bytes;
    link->seen = now;
    return true;
}

static void rv_to_server(fx_session_rendezvous *r, uint64_t now, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len <= RV_RELAY_HEAD || len > RV_MAX_DATAGRAM) return (void)r->dropped++;
    uint64_t id = load64(data + 1);
    rv_server *s = rv_server_by_id(r, id);
    if (!s) return rv_unknown(r, from, id);
    rv_link *link = NULL;
    for (size_t i = 0; i < r->links.len && !link; i++) {
        if (r->links.items[i].server == id && SAME(&r->links.items[i].player, from)) link = &r->links.items[i];
    }
    if (!link) {
        if (r->links.len >= r->config.max_links || !GROW(r->links, r->links.len + 1)) return (void)r->dropped++;
        uint64_t token = 0;
        while (!token || rv_link_by_token(r, token)) token = prng_next(&r->random);
        link = &r->links.items[r->links.len++];
        *link = (rv_link){token, id, now, *from, 0, 0, now};
    }
    if (!rv_allowed(r, now, link, len, true)) return (void)r->dropped++;
    uint8_t out[RV_MAX_DATAGRAM];
    out[0] = RV_FROM_CLIENT;
    store64(out + 1, link->token);
    memcpy(out + 9, data + 9, len - 9);
    r->relayed++;
    rv_send(r, &s->address, out, len);
}

static void rv_to_client(fx_session_rendezvous *r, uint64_t now, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len <= RV_RELAY_HEAD || len > RV_MAX_DATAGRAM) return (void)r->dropped++;
    rv_link *link = rv_link_by_token(r, load64(data + 1));
    if (!link) return (void)r->dropped++;
    /* Only the server the link is to answers through it. */
    rv_server *s = rv_server_by_id(r, link->server);
    if (!s || !SAME(&s->address, from) || !rv_allowed(r, now, link, len, false)) return (void)r->dropped++;
    uint8_t out[RV_MAX_DATAGRAM];
    out[0] = RV_FROM_SERVER;
    store64(out + 1, link->server);
    memcpy(out + 9, data + 9, len - 9);
    r->relayed++;
    rv_send(r, &link->player, out, len);
}

void fx_session_rendezvous_update(fx_session_rendezvous *r, uint64_t now) {
    uint8_t buffer[RV_MAX_DATAGRAM + 1];
    for (int taken = 0; taken < 8192; taken++) {
        fx_session_address from;
        int got = r->transport.receive(r->transport.self, &from, buffer, sizeof buffer);
        if (got < 0) break;
        size_t len = (size_t)got;
        switch (rv_kind(buffer, len)) {
        case RV_REGISTER: rv_register(r, now, &from, buffer, len); break;
        case RV_LIST: rv_list(r, &from, buffer, len); break;
        case RV_INTRODUCE: rv_introduce(r, &from, buffer, len); break;
        case RV_TO_SERVER: rv_to_server(r, now, &from, buffer, len); break;
        case RV_TO_CLIENT: rv_to_client(r, now, &from, buffer, len); break;
        default: r->dropped++;
        }
    }
    for (size_t i = 0; i < r->servers.len;) {
        if (now - MIN(now, r->servers.items[i].seen) > r->config.server_ttl_ns) r->servers.items[i] = r->servers.items[--r->servers.len];
        else i++;
    }
    for (size_t i = 0; i < r->links.len;) {
        if (now - MIN(now, r->links.items[i].seen) > r->config.link_ttl_ns) r->links.items[i] = r->links.items[--r->links.len];
        else i++;
    }
}
