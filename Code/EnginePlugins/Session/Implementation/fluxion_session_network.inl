/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Where datagrams go: a UDP socket, and a network in memory for tests. */

bool fx_session_address_parse(const char *text, uint16_t port, fx_session_address *out) {
    if (!text || !net_start()) return false;
    struct in_addr four;
    struct in6_addr six;
    if (inet_pton(AF_INET, text, &four) == 1) {
        const uint8_t *b = (const uint8_t *)&four;
        *out = fx_session_address_ip4(b[0], b[1], b[2], b[3], port);
        return true;
    }
    if (inet_pton(AF_INET6, text, &six) == 1) {
        memcpy(out->ip, &six, 16);
        out->port = port;
        return true;
    }
    return false;
}

/* --- A UDP socket ---------------------------------------------------------------- */

struct fx_session_udp {
    udp_socket s;
    bool six;
    uint16_t port;
    uint64_t failed_sends;
};

/* The address as the socket's family has it; 0 where it has no such one. */
static socklen_type to_sockaddr(const fx_session_udp *u, const fx_session_address *a, struct sockaddr_storage *out) {
    memset(out, 0, sizeof *out);
    if (u->six) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out;
        s6->sin6_family = AF_INET6;
        memcpy(&s6->sin6_addr, a->ip, 16);
        s6->sin6_port = htons(a->port);
        return sizeof *s6;
    }
    if (!fx_session_address_is_ip4(a)) return 0;
    struct sockaddr_in *s4 = (struct sockaddr_in *)out;
    s4->sin_family = AF_INET;
    memcpy(&s4->sin_addr, a->ip + 12, 4);
    s4->sin_port = htons(a->port);
    return sizeof *s4;
}

static void from_sockaddr(const struct sockaddr_storage *in, fx_session_address *out) {
    if (in->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)in;
        memcpy(out->ip, &s6->sin6_addr, 16);
        out->port = ntohs(s6->sin6_port);
    } else {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)in;
        const uint8_t *b = (const uint8_t *)&s4->sin_addr;
        *out = fx_session_address_ip4(b[0], b[1], b[2], b[3], ntohs(s4->sin_port));
    }
}

fx_session_udp *fx_session_udp_open(const fx_session_address *at, bool broadcast, fx_session_error *error) {
    fx_session_udp *u = calloc(1, sizeof *u);
    if (error) *error = FX_SESSION_SOCKET;
    if (!u) {
        if (error) *error = FX_SESSION_OUT_OF_MEMORY;
        return NULL;
    }
    if (!net_start()) goto fail;
    u->six = !fx_session_address_is_ip4(at);
    u->s = socket(u->six ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (u->s == UDP_INVALID) goto fail;
    struct sockaddr_storage address;
    socklen_type len = to_sockaddr(u, at, &address);
    int on = 1;
    if (broadcast) setsockopt(u->s, SOL_SOCKET, SO_BROADCAST, (const char *)&on, sizeof on);
    /* Room for a burst of a tick's datagrams. */
    int room = 1 << 20;
    setsockopt(u->s, SOL_SOCKET, SO_RCVBUF, (const char *)&room, sizeof room);
    setsockopt(u->s, SOL_SOCKET, SO_SNDBUF, (const char *)&room, sizeof room);
    if (bind(u->s, (struct sockaddr *)&address, len) != 0 || !udp_nonblocking(u->s)) {
        udp_close_socket(u->s);
        goto fail;
    }
    struct sockaddr_storage bound;
    socklen_type bound_len = sizeof bound;
    if (getsockname(u->s, (struct sockaddr *)&bound, &bound_len) == 0) {
        fx_session_address a;
        from_sockaddr(&bound, &a);
        u->port = a.port;
    }
    if (error) *error = FX_SESSION_OK;
    return u;
fail:
    free(u);
    return NULL;
}

void fx_session_udp_close(fx_session_udp *u) {
    if (!u) return;
    udp_close_socket(u->s);
    free(u);
}

uint16_t fx_session_udp_port(const fx_session_udp *u) {
    return u->port;
}

uint64_t fx_session_udp_failed_sends(const fx_session_udp *u) {
    return u->failed_sends;
}

static void udp_send(void *self, const fx_session_address *to, const void *data, size_t len) {
    fx_session_udp *u = self;
    struct sockaddr_storage address;
    socklen_type n = to_sockaddr(u, to, &address);
    if (!n || UDP_SEND(u->s, data, len, (struct sockaddr *)&address, n) < 0) u->failed_sends++;
}

static int udp_receive(void *self, fx_session_address *from, void *buffer, size_t cap) {
    fx_session_udp *u = self;
    for (int tries = 0; tries < 8; tries++) {
        struct sockaddr_storage address;
        socklen_type len = sizeof address;
        long n = (long)UDP_RECV(u->s, buffer, cap, (struct sockaddr *)&address, &len);
        if (n >= 0) {
            from_sockaddr(&address, from);
            return (int)n;
        }
        if (udp_would_block() || !udp_skippable()) return -1;
    }
    return -1;
}

fx_session_transport fx_session_udp_transport(fx_session_udp *u) {
    return (fx_session_transport){u, udp_send, udp_receive};
}

/* --- A network in memory ---------------------------------------------------------- */

#define DATAGRAM_ROOM 1216 /* a session's largest, relayed */

typedef struct flying {
    uint64_t arrives, order;
    fx_session_address from, to;
    uint16_t len;
    uint8_t *data;
} flying;

typedef struct nat_mapping {
    fx_session_address inside, remote;
    bool has_remote;
    uint16_t port;
} nat_mapping;

typedef struct nat_permit {
    fx_session_address inside, remote;
} nat_permit;

struct fx_session_nat_box {
    fx_session_nat_kind kind;
    uint8_t outside[4];
    uint16_t next_port;
    struct { nat_mapping *items; size_t len, cap; } mappings;
    struct { nat_permit *items; size_t len, cap; } permits;
};

struct fx_session_endpoint {
    fx_session_network *network;
    fx_session_address address;
    fx_session_nat_box *box;
};

struct fx_session_network {
    fx_session_network_conditions conditions;
    prng random;
    uint64_t now, order;
    uint64_t sent, lost, bytes;
    struct { flying *items; size_t len, cap; } in_flight;
    struct { uint8_t **items; size_t len, cap; } spare; /* datagram buffers to use again */
    struct { fx_session_endpoint **items; size_t len, cap; } endpoints;
    struct { fx_session_nat_box **items; size_t len, cap; } boxes;
};

fx_session_network *fx_session_network_create(const fx_session_network_conditions *conditions, uint64_t seed) {
    fx_session_network *n = calloc(1, sizeof *n);
    if (!n) return NULL;
    if (conditions) n->conditions = *conditions;
    prng_seed(&n->random, seed);
    return n;
}

void fx_session_network_destroy(fx_session_network *n) {
    if (!n) return;
    for (size_t i = 0; i < n->in_flight.len; i++) free(n->in_flight.items[i].data);
    for (size_t i = 0; i < n->spare.len; i++) free(n->spare.items[i]);
    for (size_t i = 0; i < n->endpoints.len; i++) free(n->endpoints.items[i]);
    for (size_t i = 0; i < n->boxes.len; i++) {
        fx_session_nat_box *b = n->boxes.items[i];
        free(b->mappings.items), free(b->permits.items), free(b);
    }
    free(n->in_flight.items), free(n->spare.items), free(n->endpoints.items), free(n->boxes.items);
    free(n);
}

void fx_session_network_set_conditions(fx_session_network *n, const fx_session_network_conditions *conditions) {
    n->conditions = *conditions;
}

uint64_t fx_session_network_now(const fx_session_network *n) {
    return n->now;
}

void fx_session_network_set_now(fx_session_network *n, uint64_t now) {
    n->now = now;
}

void fx_session_network_counts(const fx_session_network *n, uint64_t *sent, uint64_t *lost, uint64_t *bytes) {
    if (sent) *sent = n->sent;
    if (lost) *lost = n->lost;
    if (bytes) *bytes = n->bytes;
}

fx_session_nat_box *fx_session_network_nat(fx_session_network *n, fx_session_nat_kind kind, uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    fx_session_nat_box *box = calloc(1, sizeof *box);
    if (!box || !GROW(n->boxes, n->boxes.len + 1)) {
        free(box);
        return NULL;
    }
    box->kind = kind;
    box->outside[0] = a, box->outside[1] = b, box->outside[2] = c, box->outside[3] = d;
    box->next_port = 50000;
    n->boxes.items[n->boxes.len++] = box;
    return box;
}

fx_session_endpoint *fx_session_network_endpoint(fx_session_network *n, uint16_t port) {
    fx_session_endpoint *e = calloc(1, sizeof *e);
    if (!e || !GROW(n->endpoints, n->endpoints.len + 1)) {
        free(e);
        return NULL;
    }
    e->network = n;
    e->address = fx_session_address_ip4(127, 0, 0, 1, port);
    n->endpoints.items[n->endpoints.len++] = e;
    return e;
}

fx_session_endpoint *fx_session_network_endpoint_behind(fx_session_network *n, fx_session_nat_box *box, uint16_t port) {
    fx_session_endpoint *e = fx_session_network_endpoint(n, port);
    if (!e) return NULL;
    e->address = fx_session_address_ip4(10, 0, 0, 1, port);
    e->box = box;
    return e;
}

fx_session_address fx_session_endpoint_address(const fx_session_endpoint *e) {
    return e->address;
}

/* The address a datagram from inside to `to` leaves at; its way back opened
 * as the kind of NAT opens it. */
static bool box_outward(fx_session_nat_box *box, const fx_session_address *inside, const fx_session_address *to, fx_session_address *out) {
    bool symmetric = box->kind == FX_SESSION_SYMMETRIC;
    uint16_t port = 0;
    bool found = false;
    for (size_t i = 0; i < box->mappings.len && !found; i++) {
        nat_mapping *m = &box->mappings.items[i];
        if (!SAME(&m->inside, inside) || (symmetric && !SAME(&m->remote, to))) continue;
        port = m->port, found = true;
    }
    if (!found) {
        if (!GROW(box->mappings, box->mappings.len + 1)) return false;
        nat_mapping m = {*inside, symmetric ? *to : (fx_session_address){{0}, 0}, symmetric, box->next_port++};
        port = m.port;
        box->mappings.items[box->mappings.len++] = m;
    }
    bool known = false;
    for (size_t i = 0; i < box->permits.len && !known; i++) known = SAME(&box->permits.items[i].inside, inside) && SAME(&box->permits.items[i].remote, to);
    if (!known) {
        if (!GROW(box->permits, box->permits.len + 1)) return false;
        box->permits.items[box->permits.len++] = (nat_permit){*inside, *to};
    }
    *out = fx_session_address_ip4(box->outside[0], box->outside[1], box->outside[2], box->outside[3], port);
    return true;
}

/* Whether a datagram from `from` to `to`, outside, reaches `inside`. */
static bool box_lets(const fx_session_nat_box *box, const fx_session_address *inside, const fx_session_address *from, const fx_session_address *to) {
    for (size_t i = 0; i < box->mappings.len; i++) {
        const nat_mapping *m = &box->mappings.items[i];
        if (!SAME(&m->inside, inside)) continue;
        fx_session_address at = fx_session_address_ip4(box->outside[0], box->outside[1], box->outside[2], box->outside[3], m->port);
        if (!SAME(&at, to)) continue;
        switch (box->kind) {
        case FX_SESSION_FULL_CONE: return true;
        case FX_SESSION_SYMMETRIC: return SAME(&m->remote, from);
        case FX_SESSION_RESTRICTED:
            for (size_t j = 0; j < box->permits.len; j++) {
                if (SAME(&box->permits.items[j].inside, inside) && SAME(&box->permits.items[j].remote, from)) return true;
            }
            break;
        }
    }
    return false;
}

static void network_carry(fx_session_network *n, const fx_session_address *from, const fx_session_address *to, const void *data, size_t len) {
    n->sent++;
    n->bytes += len;
    if (n->conditions.loss > 0 && prng_float(&n->random) < n->conditions.loss) {
        n->lost++;
        return;
    }
    int copies = n->conditions.duplicate > 0 && prng_float(&n->random) < n->conditions.duplicate ? 2 : 1;
    if (len > DATAGRAM_ROOM) len = DATAGRAM_ROOM;
    for (int c = 0; c < copies; c++) {
        uint64_t jitter = n->conditions.jitter_ns ? prng_next(&n->random) % n->conditions.jitter_ns : 0;
        uint8_t *buffer = n->spare.len ? n->spare.items[--n->spare.len] : malloc(DATAGRAM_ROOM);
        if (!buffer) return;
        if (!GROW(n->in_flight, n->in_flight.len + 1)) {
            free(buffer);
            return;
        }
        memcpy(buffer, data, len);
        n->in_flight.items[n->in_flight.len++] = (flying){n->now + n->conditions.latency_ns + jitter, n->order++, *from, *to, (uint16_t)len, buffer};
    }
}

static void endpoint_send(void *self, const fx_session_address *to, const void *data, size_t len) {
    fx_session_endpoint *e = self;
    fx_session_address from = e->address;
    if (e->box && !box_outward(e->box, &e->address, to, &from)) return;
    network_carry(e->network, &from, to, data, len);
}

/* The one arrived first of those for the endpoint - through its NAT, those it
 * lets in. */
static int endpoint_receive(void *self, fx_session_address *from, void *buffer, size_t cap) {
    fx_session_endpoint *e = self;
    fx_session_network *n = e->network;
    size_t best = SIZE_MAX;
    for (size_t i = 0; i < n->in_flight.len; i++) {
        const flying *f = &n->in_flight.items[i];
        if (f->arrives > n->now) continue;
        if (best != SIZE_MAX) {
            const flying *b = &n->in_flight.items[best];
            if (f->arrives > b->arrives || (f->arrives == b->arrives && f->order > b->order)) continue;
        }
        bool mine = e->box ? box_lets(e->box, &e->address, &f->from, &f->to) : SAME(&f->to, &e->address);
        if (mine) best = i;
    }
    if (best == SIZE_MAX) return -1;
    flying f = n->in_flight.items[best];
    n->in_flight.items[best] = n->in_flight.items[--n->in_flight.len];
    size_t len = MIN((size_t)f.len, cap);
    memcpy(buffer, f.data, len);
    *from = f.from;
    if (GROW(n->spare, n->spare.len + 1)) n->spare.items[n->spare.len++] = f.data;
    else free(f.data);
    return (int)len;
}

fx_session_transport fx_session_endpoint_transport(fx_session_endpoint *e) {
    return (fx_session_transport){e, endpoint_send, endpoint_receive};
}
