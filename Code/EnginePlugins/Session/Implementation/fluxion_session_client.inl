/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* A client: joins one server, by its address, and speaks to it over a
 * connection once taken in. One that knows the server's public key gives it,
 * and no one between the two can stand in for the server; without it, the
 * session is still sealed, but the first answer is believed. */

struct fx_session_client {
    fx_session_transport transport;
    fx_session_client_config config;
    bool has_server_key;
    uint8_t server_key[32];
    fx_session_client_state state;
    fx_session_address server;
    uint8_t secret[32], public_key[32], server_public[32], cookie[16];
    fx_session_keys keys;
    uint8_t hello[FX_SESSION_MAX_HELLO];
    size_t hello_len;
    fx_session_connection *connection;
    uint16_t slot;
    uint64_t started, tried;
    fx_session_event events[4];
    uint8_t events_len, events_at;
};

void fx_session_client_config_default(fx_session_client_config *config, uint64_t protocol) {
    memset(config, 0, sizeof *config);
    config->protocol = protocol;
    config->connection = fx_session_connection_config_default();
    config->join_timeout_ns = 5 * NS_PER_S;
    config->resend_ns = 100 * NS_PER_MS;
}

fx_session_client *fx_session_client_create(fx_session_transport transport, const fx_session_client_config *config) {
    if (!config) return NULL;
    fx_session_client *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->transport = transport;
    c->config = *config;
    fx_session_client_set_server_key(c, config->server_key);
    c->config.server_key = NULL;
    return c;
}

void fx_session_client_set_server_key(fx_session_client *c, const uint8_t *key) {
    c->has_server_key = key != NULL;
    if (key) memcpy(c->server_key, key, 32);
}

static void client_forget(fx_session_client *c) {
    fx_session_connection_destroy(c->connection);
    c->connection = NULL;
    wipe(&c->keys, sizeof c->keys);
    wipe(c->secret, 32);
    c->state = FX_SESSION_CLIENT_DISCONNECTED;
}

void fx_session_client_destroy(fx_session_client *c) {
    if (!c) return;
    client_forget(c);
    free(c);
}

static void client_request(fx_session_client *c, uint64_t now) {
    uint8_t out[REQUEST_SIZE] = {0};
    out[0] = KIND_REQUEST;
    store64(out + 1, c->config.protocol);
    memcpy(out + 9, c->public_key, 32);
    c->transport.send(c->transport.self, &c->server, out, sizeof out);
    c->tried = now;
}

static void client_respond(fx_session_client *c, uint64_t now) {
    uint8_t out[RESPONSE_HEAD + FX_SESSION_MAX_HELLO + FX_SESSION_TAG_LENGTH], ad[9];
    out[0] = KIND_RESPONSE;
    store64(out + 1, c->config.protocol);
    memcpy(out + 9, c->public_key, 32);
    memcpy(out + 41, c->cookie, 16);
    associated(ad, KIND_RESPONSE, c->config.protocol);
    fx_session_seal(out + RESPONSE_HEAD, c->hello, c->hello_len, ad, 9, 0, c->keys.send);
    c->transport.send(c->transport.self, &c->server, out, RESPONSE_HEAD + c->hello_len + FX_SESSION_TAG_LENGTH);
    c->tried = now;
}

void fx_session_client_disconnect(fx_session_client *c, uint64_t now) {
    if (c->connection && c->state == FX_SESSION_CLIENT_CONNECTED) fx_session_connection_say_gone(c->connection, now, c->transport, &c->server, FX_SESSION_LEFT);
    client_forget(c);
}

fx_session_error fx_session_client_connect(fx_session_client *c, uint64_t now, const fx_session_address *address, const void *hello, size_t len) {
    if (len > FX_SESSION_MAX_HELLO) return FX_SESSION_TOO_LARGE;
    fx_session_client_disconnect(c, now);
    c->server = *address;
    fx_session_random(c->secret, 32);
    fx_session_public_key(c->public_key, c->secret);
    memcpy(c->hello, hello, len);
    c->hello_len = len;
    c->state = FX_SESSION_CLIENT_REQUESTING;
    c->started = now;
    client_request(c, now);
    return FX_SESSION_OK;
}

fx_session_error fx_session_client_send(fx_session_client *c, fx_session_channel channel, const void *data, size_t len) {
    if (c->state != FX_SESSION_CLIENT_CONNECTED) return FX_SESSION_NOT_CONNECTED;
    return fx_session_connection_send(c->connection, channel, data, len);
}

static void client_happen(fx_session_client *c, fx_session_event_kind kind, uint16_t slot_or_none, fx_session_reason reason) {
    if (c->events_len == 4) return;
    fx_session_event *e = &c->events[c->events_len++];
    memset(e, 0, sizeof *e);
    e->kind = kind, e->client = slot_or_none, e->reason = reason;
}

static void client_end(fx_session_client *c, fx_session_reason reason) {
    client_forget(c);
    client_happen(c, FX_SESSION_DISCONNECTED, 0, reason);
}

static void client_take(fx_session_client *c, uint64_t now, const uint8_t *data, size_t len) {
    uint8_t ad[9];
    switch (data[0]) {
    case KIND_CHALLENGE:
        if (c->state != FX_SESSION_CLIENT_REQUESTING || len != CHALLENGE_SIZE || load64(data + 1) != c->config.protocol) return;
        if (c->has_server_key && !same_bytes(c->server_key, data + 9, 32)) return;
        memcpy(c->server_public, data + 9, 32);
        memcpy(c->cookie, data + 41, 16);
        if (fx_session_keys_agree(&c->keys, c->secret, c->public_key, c->server_public, true, c->config.protocol, c->cookie)) return;
        c->state = FX_SESSION_CLIENT_RESPONDING;
        client_respond(c, now);
        return;
    case KIND_DENIED: {
        if (c->state != FX_SESSION_CLIENT_RESPONDING || len != SEALED_OVERHEAD + 1 || load64(data + 1) != 0) return;
        uint8_t reason;
        associated(ad, KIND_DENIED, c->config.protocol);
        if (fx_session_open(&reason, data + 9, len - 9, ad, 9, 0, c->keys.receive)) return;
        client_end(c, (fx_session_reason)reason);
        return;
    }
    case KIND_DATA: {
        if (c->state == FX_SESSION_CLIENT_RESPONDING) {
            /* The first sealed packet from the server: its connection made, to open it. */
            fx_session_connection *made = fx_session_connection_create(&c->config.connection, c->config.protocol, &c->keys, now);
            if (!made) return;
            if (fx_session_connection_receive(made, now, data, len)) {
                fx_session_connection_destroy(made);
                return;
            }
            wipe(&c->keys, sizeof c->keys);
            c->connection = made;
            c->state = FX_SESSION_CLIENT_CONNECTED;
            if (made->accepted >= 0) {
                c->slot = (uint16_t)made->accepted;
                client_happen(c, FX_SESSION_CONNECTED, c->slot, 0);
            }
            return;
        }
        if (c->state != FX_SESSION_CLIENT_CONNECTED) return;
        bool had = c->connection->accepted >= 0;
        if (fx_session_connection_receive(c->connection, now, data, len)) return;
        if (!had && c->connection->accepted >= 0) {
            c->slot = (uint16_t)c->connection->accepted;
            client_happen(c, FX_SESSION_CONNECTED, c->slot, 0);
        }
        return;
    }
    default: return;
    }
}

void fx_session_client_update(fx_session_client *c, uint64_t now) {
    uint8_t buffer[FX_SESSION_MAX_DATAGRAM + 1];
    for (int taken = 0; taken < 4096; taken++) {
        fx_session_address from;
        int n = c->transport.receive(c->transport.self, &from, buffer, sizeof buffer);
        if (n < 0) break;
        if (c->state == FX_SESSION_CLIENT_DISCONNECTED) continue;
        if (n == 0 || n > FX_SESSION_MAX_DATAGRAM || !SAME(&from, &c->server)) continue;
        client_take(c, now, buffer, (size_t)n);
    }
    switch (c->state) {
    case FX_SESSION_CLIENT_DISCONNECTED: break;
    case FX_SESSION_CLIENT_REQUESTING:
    case FX_SESSION_CLIENT_RESPONDING:
        if (now - MIN(now, c->started) > c->config.join_timeout_ns) client_end(c, FX_SESSION_TIMED_OUT);
        else if (now - MIN(now, c->tried) >= c->config.resend_ns) {
            if (c->state == FX_SESSION_CLIENT_REQUESTING) client_request(c, now);
            else client_respond(c, now);
        }
        break;
    case FX_SESSION_CLIENT_CONNECTED: {
        fx_session_connection *k = c->connection;
        if (k->said_gone) client_end(c, (fx_session_reason)k->said_gone);
        else if (k->broken) {
            fx_session_connection_say_gone(k, now, c->transport, &c->server, FX_SESSION_BROKEN);
            client_end(c, FX_SESSION_BROKEN);
        } else if (fx_session_connection_timed_out(k, now)) client_end(c, FX_SESSION_TIMED_OUT);
        else fx_session_connection_flush(k, now, c->transport, &c->server);
        break;
    }
    }
}

bool fx_session_client_next(fx_session_client *c, fx_session_event *out) {
    if (c->events_at < c->events_len) {
        *out = c->events[c->events_at++];
        return true;
    }
    c->events_len = c->events_at = 0;
    fx_session_message m;
    if (c->state != FX_SESSION_CLIENT_CONNECTED || !fx_session_connection_next(c->connection, &m)) {
        out->kind = FX_SESSION_NONE;
        return false;
    }
    memset(out, 0, sizeof *out);
    out->kind = FX_SESSION_MESSAGE;
    out->channel = m.channel;
    out->client = c->slot;
    out->data = m.data, out->len = m.len;
    return true;
}

fx_session_client_state fx_session_client_get_state(const fx_session_client *c) {
    return c->state;
}

uint16_t fx_session_client_slot(const fx_session_client *c) {
    return c->slot;
}

bool fx_session_client_stats(const fx_session_client *c, fx_session_stats *out) {
    if (c->state != FX_SESSION_CLIENT_CONNECTED) return false;
    fx_session_connection_stats(c->connection, out);
    return true;
}
