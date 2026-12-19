/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* A server: clients join it in slots, each with a connection of its own.
 *
 * Joining is a handshake of two round trips. A client asks with its public
 * key, in a request padded so that what answers it is smaller; the server
 * answers with its own key and a cookie, remembering nothing; the client
 * sends the cookie back with its hello, sealed under the keys both ends now
 * share; and the server, the cookie found good, takes it into a slot. The
 * costly key agreement runs at most max_handshakes_per_second a second. */

typedef struct slot {
    fx_session_connection *connection;
    fx_session_address address;
} slot;

typedef struct happened {
    uint16_t client;
    uint8_t reason;
    uint8_t *hello; /* a joining's, owned; NULL for a going */
    size_t hello_len;
} happened;

struct fx_session_server {
    fx_session_transport transport;
    fx_session_server_config config;
    uint8_t public_key[32], secret_key[32], cookie_secret[32];
    slot *slots;
    uint16_t clients;
    struct { happened *items; size_t len, cap; } happened;
    size_t happened_at;
    uint8_t *given;
    uint16_t reading;
    double handshake_tokens;
    uint64_t refilled;
    bool discovery;
    uint8_t name_len, info_len;
    uint8_t name[FX_SESSION_MAX_TEXT], info[FX_SESSION_MAX_TEXT];
    uint64_t refused;
};

void fx_session_server_config_default(fx_session_server_config *config, uint64_t protocol) {
    memset(config, 0, sizeof *config);
    config->protocol = protocol;
    config->max_clients = 16;
    config->connection = fx_session_connection_config_default();
    config->max_handshakes_per_second = 200;
    config->max_datagrams_per_update = 4096;
}

fx_session_server *fx_session_server_create(fx_session_transport transport, const fx_session_server_config *config) {
    if (!config || !config->max_clients) return NULL;
    fx_session_server *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->slots = calloc(config->max_clients, sizeof *s->slots);
    if (!s->slots) {
        free(s);
        return NULL;
    }
    s->transport = transport;
    s->config = *config;
    if (config->secret_key) memcpy(s->secret_key, config->secret_key, 32);
    else fx_session_random(s->secret_key, 32);
    s->config.secret_key = NULL;
    fx_session_public_key(s->public_key, s->secret_key);
    fx_session_random(s->cookie_secret, 32);
    s->handshake_tokens = config->max_handshakes_per_second;
    if (config->name) fx_session_server_describe(s, config->name, config->info);
    s->config.name = s->config.info = NULL;
    return s;
}

void fx_session_server_destroy(fx_session_server *s) {
    if (!s) return;
    for (uint16_t i = 0; i < s->config.max_clients; i++) fx_session_connection_destroy(s->slots[i].connection);
    free(s->slots);
    for (size_t i = s->happened_at; i < s->happened.len; i++) free(s->happened.items[i].hello);
    free(s->happened.items);
    free(s->given);
    wipe(s->secret_key, 32), wipe(s->cookie_secret, 32);
    free(s);
}

static void server_drop(fx_session_server *s, uint64_t now, uint16_t client, fx_session_reason reason, bool tell) {
    slot *sl = &s->slots[client];
    if (tell) fx_session_connection_say_gone(sl->connection, now, s->transport, &sl->address, reason);
    fx_session_connection_destroy(sl->connection);
    sl->connection = NULL;
    s->clients--;
    /* Its going is known even when memory is short: the slot is empty. */
    if (GROW(s->happened, s->happened.len + 1)) s->happened.items[s->happened.len++] = (happened){client, (uint8_t)reason, NULL, 0};
}

void fx_session_server_close(fx_session_server *s, uint64_t now) {
    for (uint16_t i = 0; i < s->config.max_clients; i++) {
        if (s->slots[i].connection) server_drop(s, now, i, FX_SESSION_SERVER_CLOSED, true);
    }
}

void fx_session_server_describe(fx_session_server *s, const char *name, const char *info) {
    size_t n = name ? strlen(name) : 0, i = info ? strlen(info) : 0;
    s->name_len = (uint8_t)MIN(n, (size_t)FX_SESSION_MAX_TEXT);
    s->info_len = (uint8_t)MIN(i, (size_t)FX_SESSION_MAX_TEXT);
    memcpy(s->name, name ? name : "", s->name_len);
    memcpy(s->info, info ? info : "", s->info_len);
    s->discovery = true;
}

void fx_session_server_public_key(const fx_session_server *s, uint8_t out[32]) {
    memcpy(out, s->public_key, 32);
}

uint16_t fx_session_server_clients(const fx_session_server *s) {
    return s->clients;
}

bool fx_session_server_address_of(const fx_session_server *s, uint16_t client, fx_session_address *out) {
    if (client >= s->config.max_clients || !s->slots[client].connection) return false;
    *out = s->slots[client].address;
    return true;
}

bool fx_session_server_stats(const fx_session_server *s, uint16_t client, fx_session_stats *out) {
    if (client >= s->config.max_clients || !s->slots[client].connection) return false;
    fx_session_connection_stats(s->slots[client].connection, out);
    return true;
}

uint64_t fx_session_server_refused(const fx_session_server *s) {
    return s->refused;
}

fx_session_error fx_session_server_send(fx_session_server *s, uint16_t client, fx_session_channel channel, const void *data, size_t len) {
    if (client >= s->config.max_clients || !s->slots[client].connection) return FX_SESSION_NOT_CONNECTED;
    return fx_session_connection_send(s->slots[client].connection, channel, data, len);
}

void fx_session_server_broadcast(fx_session_server *s, fx_session_channel channel, const void *data, size_t len) {
    for (uint16_t i = 0; i < s->config.max_clients; i++) {
        if (s->slots[i].connection) fx_session_connection_send(s->slots[i].connection, channel, data, len);
    }
}

void fx_session_server_kick(fx_session_server *s, uint64_t now, uint16_t client) {
    if (client < s->config.max_clients && s->slots[client].connection) server_drop(s, now, client, FX_SESSION_KICKED, true);
}

static int slot_of(const fx_session_server *s, const fx_session_address *address) {
    if (!s->clients) return -1;
    for (uint16_t i = 0; i < s->config.max_clients; i++) {
        if (s->slots[i].connection && SAME(&s->slots[i].address, address)) return i;
    }
    return -1;
}

static void server_challenge(fx_session_server *s, uint64_t now, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len != REQUEST_SIZE || load64(data + 1) != s->config.protocol || slot_of(s, from) >= 0) {
        s->refused++;
        return;
    }
    uint8_t out[CHALLENGE_SIZE];
    out[0] = KIND_CHALLENGE;
    store64(out + 1, s->config.protocol);
    memcpy(out + 9, s->public_key, 32);
    make_cookie(out + 41, s->cookie_secret, from, data + 9, now / COOKIE_PERIOD_NS);
    s->transport.send(s->transport.self, from, out, sizeof out);
}

static void server_deny(fx_session_server *s, const fx_session_address *to, fx_session_keys *keys, fx_session_reason reason) {
    uint8_t out[SEALED_OVERHEAD + 1], r = (uint8_t)reason;
    size_t n = seal_packet(out, KIND_DENIED, s->config.protocol, 0, &r, 1, keys->send);
    s->transport.send(s->transport.self, to, out, n);
    wipe(keys, sizeof *keys);
}

static void server_respond(fx_session_server *s, uint64_t now, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len < RESPONSE_HEAD + FX_SESSION_TAG_LENGTH || len > RESPONSE_HEAD + FX_SESSION_MAX_HELLO + FX_SESSION_TAG_LENGTH || load64(data + 1) != s->config.protocol || slot_of(s, from) >= 0) {
        s->refused++;
        return;
    }
    const uint8_t *public_key = data + 9, *cookie = data + 41;
    if (!cookie_good(s->cookie_secret, from, public_key, now, cookie) || s->handshake_tokens < 1) {
        s->refused++;
        return;
    }
    s->handshake_tokens -= 1;
    fx_session_keys keys;
    if (fx_session_keys_agree(&keys, s->secret_key, s->public_key, public_key, false, s->config.protocol, cookie)) {
        s->refused++;
        return;
    }
    uint8_t hello[FX_SESSION_MAX_HELLO], ad[9];
    associated(ad, KIND_RESPONSE, s->config.protocol);
    size_t hello_len = len - RESPONSE_HEAD - FX_SESSION_TAG_LENGTH;
    if (fx_session_open(hello, data + RESPONSE_HEAD, len - RESPONSE_HEAD, ad, 9, 0, keys.receive)) {
        wipe(&keys, sizeof keys);
        s->refused++;
        return;
    }
    int free_slot = -1;
    for (uint16_t i = 0; i < s->config.max_clients && free_slot < 0; i++) {
        if (!s->slots[i].connection) free_slot = i;
    }
    if (free_slot < 0) return server_deny(s, from, &keys, FX_SESSION_FULL);
    uint8_t *copy = malloc(hello_len ? hello_len : 1);
    fx_session_connection *c = malloc(sizeof *c);
    if (!copy || !c || !GROW(s->happened, s->happened.len + 1)) {
        free(copy), free(c);
        return server_deny(s, from, &keys, FX_SESSION_FULL);
    }
    memcpy(copy, hello, hello_len);
    s->happened.items[s->happened.len++] = (happened){(uint16_t)free_slot, 0, copy, hello_len};
    connection_init(c, &s->config.connection, s->config.protocol, &keys, now);
    wipe(&keys, sizeof keys);
    c->announce = free_slot;
    s->slots[free_slot] = (slot){c, *from};
    s->clients++;
}

static void server_answer(fx_session_server *s, const fx_session_address *from, const uint8_t *data, size_t len) {
    if (len != QUERY_SIZE || load64(data + 1) != s->config.protocol || !s->discovery) {
        s->refused++;
        return;
    }
    uint8_t out[QUERY_SIZE];
    out[0] = KIND_ANSWER;
    memcpy(out + 1, data + 1, 16);
    store16(out + 17, s->clients);
    store16(out + 19, s->config.max_clients);
    size_t at = 21;
    out[at++] = s->name_len;
    memcpy(out + at, s->name, s->name_len), at += s->name_len;
    out[at++] = s->info_len;
    memcpy(out + at, s->info, s->info_len), at += s->info_len;
    s->transport.send(s->transport.self, from, out, at);
}

static void server_take(fx_session_server *s, uint64_t now, const fx_session_address *from, const uint8_t *data, size_t len) {
    switch (data[0]) {
    case KIND_DATA: {
        int i = slot_of(s, from);
        if (i < 0) s->refused++;
        else fx_session_connection_receive(s->slots[i].connection, now, data, len);
        break;
    }
    case KIND_REQUEST: server_challenge(s, now, from, data, len); break;
    case KIND_RESPONSE: server_respond(s, now, from, data, len); break;
    case KIND_QUERY: server_answer(s, from, data, len); break;
    default: s->refused++;
    }
}

void fx_session_server_update(fx_session_server *s, uint64_t now) {
    uint64_t elapsed = now > s->refilled ? now - s->refilled : 0;
    s->refilled = now;
    double most = s->config.max_handshakes_per_second;
    s->handshake_tokens = MIN(most, s->handshake_tokens + most * (double)elapsed / NS_PER_S);

    uint8_t buffer[FX_SESSION_MAX_DATAGRAM + 1];
    for (uint32_t taken = 0; taken < s->config.max_datagrams_per_update; taken++) {
        fx_session_address from;
        int n = s->transport.receive(s->transport.self, &from, buffer, sizeof buffer);
        if (n < 0) break;
        if (n == 0 || n > FX_SESSION_MAX_DATAGRAM) {
            s->refused++;
            continue;
        }
        server_take(s, now, &from, buffer, (size_t)n);
    }

    for (uint16_t i = 0; i < s->config.max_clients; i++) {
        fx_session_connection *c = s->slots[i].connection;
        if (!c) continue;
        if (c->said_gone) server_drop(s, now, i, (fx_session_reason)c->said_gone, false);
        else if (c->broken) server_drop(s, now, i, FX_SESSION_BROKEN, true);
        else if (fx_session_connection_timed_out(c, now)) server_drop(s, now, i, FX_SESSION_TIMED_OUT, false);
        else fx_session_connection_flush(c, now, s->transport, &s->slots[i].address);
    }
}

bool fx_session_server_next(fx_session_server *s, fx_session_event *out) {
    free(s->given);
    s->given = NULL;
    if (s->happened_at < s->happened.len) {
        happened h = s->happened.items[s->happened_at++];
        memset(out, 0, sizeof *out);
        out->client = h.client;
        if (h.hello) {
            s->given = h.hello;
            out->kind = FX_SESSION_CONNECTED;
            out->data = h.hello, out->len = h.hello_len;
        } else {
            out->kind = FX_SESSION_DISCONNECTED;
            out->reason = (fx_session_reason)h.reason;
        }
        return true;
    }
    s->happened.len = s->happened_at = 0;
    for (; s->reading < s->config.max_clients; s->reading++) {
        fx_session_connection *c = s->slots[s->reading].connection;
        fx_session_message m;
        if (c && fx_session_connection_next(c, &m)) {
            out->kind = FX_SESSION_MESSAGE;
            out->client = s->reading;
            out->channel = m.channel;
            out->reason = 0;
            out->data = m.data, out->len = m.len;
            return true;
        }
    }
    s->reading = 0;
    out->kind = FX_SESSION_NONE;
    return false;
}
