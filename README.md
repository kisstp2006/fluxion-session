# Fluxion Session

Sessions for networked games, over UDP: a server that clients join, every packet
sealed, and three channels a message can go on. A C core with a C3 module and a
C# layer over it.

A game's state goes out tens of times a second, and a datagram lost is better
forgotten than waited for. A chat line, a kill or a map change still has to
arrive, in order. Here both go over one UDP socket. Lost datagrams are not
resent; what is reliable is resent until it is acknowledged. The other end
receives as few datagrams as the messages fit in, each acknowledging the last
33 that came.

It knows nothing of the engine. It needs a clock, a way to send datagrams, and
a way to receive them. A dedicated server, a listen server and a client all use
it the same way.

## Use

```c
// The server: a dedicated one, or the host's own beside its client.
fx_session_address any = fx_session_address_ip4(0, 0, 0, 0, 27015);
fx_session_udp *socket = fx_session_udp_open(&any, true, NULL);
fx_session_server_config config;
fx_session_server_config_default(&config, 0xC520001); // what game, what version
config.max_clients = 10;
config.name = "My server", config.info = "de_dust2";  // answered to a LAN search
fx_session_server *server = fx_session_server_create(fx_session_udp_transport(socket), &config);

// Each tick:
fx_session_server_update(server, now_ns);
fx_session_event e;
while (fx_session_server_next(server, &e)) switch (e.kind) {
    case FX_SESSION_CONNECTED:    joined(e.client, e.data, e.len); break; /* its hello */
    case FX_SESSION_DISCONNECTED: left(e.client, fx_session_reason_name(e.reason)); break;
    case FX_SESSION_MESSAGE:      handle(e.client, e.channel, e.data, e.len); break;
    default: break;
}
fx_session_server_broadcast(server, FX_SESSION_SEQUENCED, snapshot, snapshot_len);
```

```csharp
// The client.
using var socket = new Udp(Address.Ip4(0, 0, 0, 0, 0));
using var client = new Client(socket.Transport, 0xC520001);
client.Connect(nowNs, Address.Parse("192.168.1.20", 27015), "player name");

// Each tick:
client.Update(nowNs);
while (client.Next(out var e))
    if (e.Kind == EventKind.Message) Handle(e.Channel, e.Data);
client.Send(Channel.Unreliable, input);
```

The time passed in is nanoseconds of a clock that only goes forward. Nothing in
the library reads the clock or waits. `update` takes what has come and sends
what is waiting, and returns.

## Pieces

| | What it is |
| --- | --- |
| `fx_session_server` | Clients in slots up to `max_clients`. `update`, `next`, `send`, `broadcast`, `kick`, `close`, `clients`, `address_of` and `stats` for a client's round trip and counts. |
| `fx_session_client` | Joins one server. `connect` with a hello of up to 256 bytes (a name, a password, a token), then `update`, `next`, `send` and `disconnect`. A `server_key` in its config refuses a server with any other key. |
| `fx_session_connection` | One end of a session once the keys are agreed: channels, acknowledgements, round trip, loss, the budget, and `stats`. |
| `fx_session_channel` | `UNRELIABLE`: arrives or not, in any order. `SEQUENCED`: arrives or not, never after a newer one. `RELIABLE`: arrives once, in order; up to `max_message` (64 KiB), sent in pieces when larger than a datagram. |
| `fx_session_browser` | Finds servers on a LAN: `search` to the broadcast address, `update`, then `found`, with each server's name, info, players and ping. |
| `fx_session_rendezvous` | A rendezvous server, for a machine the internet reaches: servers say they are there and are given an id, players list them and are introduced, and it carries the sessions no NAT lets through. `zig build rendezvous` makes `fluxion-rendezvous [--port 27000]`. |
| `fx_session_nat` | A game's way through NATs: a transport over its socket's that a server or client is given. A server `register`s; a player `search`es, `introduce`s itself to one by id and joins `direct`, or `fx_session_relayed(id)` where that does not open. |
| `fx_session_transport` | The two calls a session makes: send this there, and give me what has come without waiting. `fx_session_udp` is a socket. `fx_session_network` is a network in memory for tests, with latency, jitter, loss, duplication and NATs. |
| `fx_session_bits` | A writer and a reader: values of 1 to 64 bits, varints, quantized floats, angles at 16 bits. They build small messages; one that lies about its length is refused. They are inline in the header; the library exports the same calls for C3 and C#. |
| `fx_session_reason` | Why a session ended: `LEFT`, `KICKED`, `TIMED_OUT`, `SERVER_CLOSED`, `BROKEN`, `FULL`, `REFUSED`. |

A message received is good until the next `next`.

## Security

- **Sealed both ways.** Every packet after the handshake is sealed with
  ChaCha20-Poly1305. Each way has its own key, drawn with HKDF-SHA256 from an
  X25519 agreement. A packet's number is its nonce and is never used twice. A
  packet that has been changed, forged, or replayed is refused, and nothing
  changes. The primitives are the library's own, checked against RFC 7748 and
  an independent implementation.
- **A forged address gets nothing.** A request has to be 256 bytes, and the
  challenge that answers it is 57 bytes. The challenge carries a cookie: an
  HMAC of the asker's address, its key and the time. The server keeps no state
  until the cookie comes back, and only the real address receives it. The
  costly key agreement runs at most `max_handshakes_per_second` times a second.
- **The server's identity.** With `server_key`, the client refuses a server
  that cannot prove it holds that key, so nothing in between can stand in for
  it. Without it, the session is still sealed, but the first answer is trusted.
  A server keeps its key from run to run with `secret_key`.
- **Bounded.** Datagrams are 1200 bytes at most. A reliable message is at most
  `max_message`. At most `max_queued` reliable bytes wait to be sent. 256
  reliable messages are in flight at a time, and a receiving end never holds
  more. An update takes a bounded number of datagrams. A peer that sends
  nonsense under a valid seal is disconnected as `BROKEN`.
- **Answers on the LAN are not sealed.** They are a list to pick from. Joining
  is what is sealed.

## Across the internet

A server behind a NAT is reached through a rendezvous server. The server says
it is there every ten seconds, which keeps its NAT open to the rendezvous, and
the rendezvous learns the address the world sees it at. A player asks for the
servers of a game, and to be introduced to one: the rendezvous tells each the
other's address, the server sends the player a few datagrams - which open its
NAT to them - and the player joins it directly. Where two NATs give a new port
for each address they send to, nothing opens: the player joins
`fx_session_relayed(id)` instead, and the rendezvous carries the session's
datagrams between them, sealed end to end as ever, so it carries what it cannot
read.

```c
// The server: its socket's datagrams through the NAT helper first.
fx_session_nat *nat = fx_session_nat_create(fx_session_udp_transport(socket), &rendezvous, protocol, NULL, seed);
fx_session_server *server = fx_session_server_create(fx_session_nat_transport(nat), &config);
fx_session_nat_register(nat, now_ns, "My server", "de_dust2", players, 10);
// Each tick: fx_session_nat_update(nat, now_ns) before fx_session_server_update.

// The player: found, introduced, joined directly - or through the rendezvous.
fx_session_nat_search(nat);                  // later: fx_session_nat_found
fx_session_nat_introduce(nat, now_ns, id);   // later: fx_session_nat_direct
fx_session_client_connect(client, now_ns, &direct, "name", 4);
// Not joined in a few seconds:
fx_session_address relayed = fx_session_relayed(id);
fx_session_client_connect(client, now_ns, &relayed, "name", 4);
```

The rendezvous keeps nothing for what asks but a server's own word and a
player's relayed datagrams; it answers no more than it is asked, forgets a
server not heard of for 30 seconds and a link unused for a minute, and carries
at most 512 KiB a second each way for a player. The network in memory has NATs
of the three kinds (`fx_session_network_nat`,
`fx_session_network_endpoint_behind`): full cone, port-restricted - most home
routers - and symmetric; the tests join through each.

## Systems

| | |
| --- | --- |
| Windows | Winsock; randomness from `BCryptGenRandom`. Tested. |
| Linux | BSD sockets; randomness from `getrandom`. Tested (Ubuntu 24.04, under WSL). |
| Android | The same code as Linux's, randomness from `arc4random_buf`. Built and linked with the NDK (API 24); not yet run on a device. |

A browser transport is not there yet.

## Speed

Against the Zig library this replaced, best of three runs each, run one after
the other (`zig build bench`, a 4-core laptop):

| Case | Zig | C | |
| --- | --- | --- | --- |
| a 64-entity snapshot packed into bits | 4.39 µs | 1.34 µs | 69% less |
| the same read back | 3.25 µs | 0.84 µs | 74% less |
| a full datagram (1175 bytes) sealed | 2.79 µs | 1.56 µs | 44% less |
| the same opened | 2.80 µs | 1.55 µs | 45% less |
| 64 bytes sealed | 383 ns | 261 ns | 32% less |
| 64 bytes opened | 391 ns | 262 ns | 33% less |
| a client joining, from nothing | 248 µs | 202 µs | 19% less |
| a server's tick: 16 clients, a snapshot each | 93 µs | 64 µs | 31% less |
| a 64 KiB reliable message, client to server | 501 µs | 284 µs | 43% less |

ChaCha20 runs four or eight blocks at once in vector registers; Poly1305 in
64-bit limbs; the bit writer and reader are inline in the header. A reliable
piece that arrives in order is handed on without being copied, and the
datagrams of the network in memory are pooled.

## Layout

| Folder | What is in it |
| --- | --- |
| `Code/EnginePlugins/Session/` | The C header (`fluxion_session.h`), the core (`Implementation/`: crypto, the connection, the server, the client, the browser, NATs and the rendezvous, and the system's parts in `Win/` and `Posix/`), the C3 module (`C3/`) and the C# layer (`Managed/Fluxion.Session/`). |
| `UnitTests/EnginePluginsTest/Session/` | The C, C3 and C# tests, over a network in memory and UDP on this machine. |
| `Tools/Bench/` | The benchmark. |
| `Tools/Rendezvous/` | `fluxion-rendezvous`, the rendezvous server. |

## Build

```bash
zig build test                   # the C API
zig build native                 # fluxion_session (shared) and fluxion_session_static
zig build rendezvous             # fluxion-rendezvous
zig build test-c3 -Dc3c=<c3c>    # the C3 module
zig build test-managed           # the C# layer (.NET 10)
zig build bench [-- --out session.json]
```

The Zig API (`src/`) was replaced by this C core on 2026-12-07; a Zig program
uses the C header (`@cImport` or `addTranslateC`). Versions up to 0.2 are the Zig
library.

## Licence

MIT OR Apache-2.0, at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
