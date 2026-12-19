// SPDX-License-Identifier: MIT OR Apache-2.0
<*
 Fluxion Session for C3: sessions for networked games over UDP through the C
 core (../fluxion_session.h) - a server that clients join, every packet
 sealed, three channels a message can go on. Link fluxion_session_static
 (`zig build native`) and, on Windows, ws2_32 and bcrypt; or the shared
 fluxion_session.

 ```c3
 import fluxion::session;

 session::Udp socket = session::udp_open(session::ip4(0, 0, 0, 0, 27015))!;
 session::ServerConfig config = session::server_config(0xC520001);
 session::Server server = session::server(socket.transport(), &config)!;
 // Each tick:
 server.update(now_ns);
 session::Event e;
 while (server.next(&e)) { ... }
 server.broadcast(session::SEQUENCED, snapshot);
 ```

 Time is nanoseconds of a clock that only goes forward; nothing waits. A
 message received is good until the next call of next.
*>
module fluxion::session;

const uint ABI_VERSION = 1;
const usz MAX_DATAGRAM = 1200;
const usz MAX_HELLO = 256;
const usz MAX_PIECE = 1161;
const usz SEALED_OVERHEAD = 25;
const usz TAG_LENGTH = 16;

// Channels.
const CInt UNRELIABLE = 0;
const CInt SEQUENCED = 1;
const CInt RELIABLE = 2;

// Why a session ended.
const CInt LEFT = 1;
const CInt KICKED = 2;
const CInt TIMED_OUT = 3;
const CInt SERVER_CLOSED = 4;
const CInt BROKEN = 5;
const CInt FULL = 6;
const CInt REFUSED = 7;

// What happened.
const CInt NONE = 0;
const CInt CONNECTED = 1;
const CInt DISCONNECTED = 2;
const CInt MESSAGE = 3;

// A client's state.
const CInt CLIENT_DISCONNECTED = 0;
const CInt CLIENT_REQUESTING = 1;
const CInt CLIENT_RESPONDING = 2;
const CInt CLIENT_CONNECTED = 3;

// The kinds of NAT a network in memory has.
const CInt FULL_CONE = 0;
const CInt RESTRICTED = 1;
const CInt SYMMETRIC = 2;

excuse { TOO_LARGE, QUEUE_FULL, OUT_OF_MEMORY, NOT_CONNECTED, FORGED, REPLAYED, MALFORMED, BAD_KEY, SOCKET }

<* fx_session_address: IPv6 bytes, an IPv4 one mapped. *>
struct Address
{
	char[16] ip;
	ushort port;
}

alias SendFn = fn void(void* self, Address* to, void* data, usz len);
alias ReceiveFn = fn CInt(void* self, Address* from, void* buffer, usz cap);

<* fx_session_transport: where datagrams go, and come from. *>
struct Transport
{
	void* self;
	SendFn send;
	ReceiveFn receive;
}

struct NetworkConditions
{
	ulong latency_ns;
	ulong jitter_ns;
	float loss;
	float duplicate;
}

struct Keys
{
	char[32] send;
	char[32] receive;
}

<* fx_session_bits: a writer or a reader of bits; failed once it ran out. *>
struct Bits
{
	char* data;
	usz len;
	usz at;
	bool failed;
}

struct ConnectionConfig
{
	uint rate;
	ulong timeout_ns;
	ulong keepalive_ns;
	uint max_message;
	uint max_queued;
}

struct Stats
{
	ulong sent_packets;
	ulong sent_bytes;
	ulong received_packets;
	ulong received_bytes;
	ulong lost_packets;
	ulong dropped_messages;
	ulong refused_packets;
	double rtt_ns;
	float loss;
	uint queued;
}

struct Message
{
	CInt channel;
	char* data_ptr;
	usz len;
}

<* fx_session_event: a joining (data its hello), a going, a message. *>
struct Event
{
	CInt kind;
	CInt channel;
	CInt reason;
	ushort client;
	char* data_ptr;
	usz len;
}

struct ServerConfig
{
	ulong protocol;
	ushort max_clients;
	ConnectionConfig connection;
	char* secret_key;
	uint max_handshakes_per_second;
	ZString name;
	ZString info;
	uint max_datagrams_per_update;
}

struct ClientConfig
{
	ulong protocol;
	ConnectionConfig connection;
	char* server_key;
	ulong join_timeout_ns;
	ulong resend_ns;
}

struct Found
{
	Address address;
	ulong id;
	ulong ping_ns;
	ushort players;
	ushort most;
	char[65] name;
	char[65] info;
}

struct NatConfig
{
	ulong register_every_ns;
	char pings;
	ulong ping_every_ns;
	ulong ask_every_ns;
}

struct RendezvousConfig
{
	ulong server_ttl_ns;
	ulong link_ttl_ns;
	uint max_servers;
	uint max_links;
	ulong max_relay_bytes_per_second;
	uint page;
}

typedef Udp = void*;
typedef Network = void*;
typedef Endpoint = void*;
typedef NatBox = void*;
typedef Connection = void*;
typedef Server = void*;
typedef Client = void*;
typedef Browser = void*;
typedef Nat = void*;
typedef Rendezvous = void*;

extern fn uint fx_session_abi_version();
extern fn ZString fx_session_error_name(CInt error);
extern fn ZString fx_session_reason_name(CInt reason);
extern fn Address fx_session_address_ip4(char a, char b, char c, char d, ushort port);
extern fn bool fx_session_address_parse(ZString text, ushort port, Address* out);
extern fn bool fx_session_address_equal(Address* a, Address* b);
extern fn bool fx_session_address_is_ip4(Address* a);

extern fn Udp fx_session_udp_open(Address* at, bool broadcast, CInt* error);
extern fn void fx_session_udp_close(Udp udp);
extern fn ushort fx_session_udp_port(Udp udp);
extern fn ulong fx_session_udp_failed_sends(Udp udp);
extern fn Transport fx_session_udp_transport(Udp udp);

extern fn Network fx_session_network_create(NetworkConditions* conditions, ulong seed);
extern fn void fx_session_network_destroy(Network network);
extern fn void fx_session_network_set_conditions(Network network, NetworkConditions* conditions);
extern fn ulong fx_session_network_now(Network network);
extern fn void fx_session_network_set_now(Network network, ulong now);
extern fn void fx_session_network_counts(Network network, ulong* sent, ulong* lost, ulong* bytes);
extern fn Endpoint fx_session_network_endpoint(Network network, ushort port);
extern fn Endpoint fx_session_network_endpoint_behind(Network network, NatBox box, ushort port);
extern fn NatBox fx_session_network_nat(Network network, CInt kind, char a, char b, char c, char d);
extern fn Address fx_session_endpoint_address(Endpoint endpoint);
extern fn Transport fx_session_endpoint_transport(Endpoint endpoint);

extern fn void fx_session_random(void* out, usz len);
extern fn void fx_session_public_key(char* public_key, char* secret_key);
extern fn CInt fx_session_keys_agree(Keys* out, char* secret_key, char* own_public, char* other_public, bool client, ulong protocol, char* cookie);
extern fn void fx_session_seal(char* out, void* message, usz len, void* header, usz header_len, ulong number, char* key);
extern fn CInt fx_session_open(char* out, void* sealed, usz len, void* header, usz header_len, ulong number, char* key);

extern fn Bits fx_session_bits_writer(void* buffer, usz len);
extern fn Bits fx_session_bits_reader(void* data, usz len);
extern fn void fx_session_bits_write(Bits* w, ulong value, CUInt count);
extern fn void fx_session_bits_write_bool(Bits* w, bool value);
extern fn void fx_session_bits_write_varint(Bits* w, ulong value);
extern fn void fx_session_bits_write_quantized(Bits* w, float value, float min, float max, float step);
extern fn void fx_session_bits_write_angle(Bits* w, float radians);
extern fn void fx_session_bits_write_bytes(Bits* w, void* data, usz len);
extern fn usz fx_session_bits_used(Bits* w);
extern fn ulong fx_session_bits_read(Bits* r, CUInt count);
extern fn bool fx_session_bits_read_bool(Bits* r);
extern fn ulong fx_session_bits_read_varint(Bits* r);
extern fn float fx_session_bits_read_quantized(Bits* r, float min, float max, float step);
extern fn float fx_session_bits_read_angle(Bits* r);
extern fn usz fx_session_bits_read_bytes(Bits* r, void* out, usz cap, usz most);
extern fn bool fx_session_bits_done(Bits* r);

extern fn ConnectionConfig fx_session_connection_config_default();
extern fn Connection fx_session_connection_create(ConnectionConfig* config, ulong protocol, Keys* keys, ulong now);
extern fn void fx_session_connection_destroy(Connection c);
extern fn CInt fx_session_connection_send(Connection c, CInt channel, void* data, usz len);
extern fn void fx_session_connection_flush(Connection c, ulong now, Transport out, Address* to);
extern fn CInt fx_session_connection_receive(Connection c, ulong now, void* packet, usz len);
extern fn bool fx_session_connection_next(Connection c, Message* out);
extern fn bool fx_session_connection_timed_out(Connection c, ulong now);
extern fn void fx_session_connection_say_gone(Connection c, ulong now, Transport out, Address* to, CInt reason);
extern fn CInt fx_session_connection_said_gone(Connection c);
extern fn void fx_session_connection_stats(Connection c, Stats* out);

extern fn void fx_session_server_config_default(ServerConfig* config, ulong protocol);
extern fn Server fx_session_server_create(Transport transport, ServerConfig* config);
extern fn void fx_session_server_destroy(Server s);
extern fn void fx_session_server_close(Server s, ulong now);
extern fn void fx_session_server_describe(Server s, ZString name, ZString info);
extern fn void fx_session_server_public_key(Server s, char* out);
extern fn ushort fx_session_server_clients(Server s);
extern fn bool fx_session_server_address_of(Server s, ushort client, Address* out);
extern fn bool fx_session_server_stats(Server s, ushort client, Stats* out);
extern fn ulong fx_session_server_refused(Server s);
extern fn CInt fx_session_server_send(Server s, ushort client, CInt channel, void* data, usz len);
extern fn void fx_session_server_broadcast(Server s, CInt channel, void* data, usz len);
extern fn void fx_session_server_kick(Server s, ulong now, ushort client);
extern fn void fx_session_server_update(Server s, ulong now);
extern fn bool fx_session_server_next(Server s, Event* out);

extern fn void fx_session_client_config_default(ClientConfig* config, ulong protocol);
extern fn Client fx_session_client_create(Transport transport, ClientConfig* config);
extern fn void fx_session_client_destroy(Client c);
extern fn void fx_session_client_set_server_key(Client c, char* key);
extern fn CInt fx_session_client_connect(Client c, ulong now, Address* address, void* hello, usz len);
extern fn void fx_session_client_disconnect(Client c, ulong now);
extern fn CInt fx_session_client_send(Client c, CInt channel, void* data, usz len);
extern fn void fx_session_client_update(Client c, ulong now);
extern fn bool fx_session_client_next(Client c, Event* out);
extern fn CInt fx_session_client_get_state(Client c);
extern fn ushort fx_session_client_slot(Client c);
extern fn bool fx_session_client_stats(Client c, Stats* out);

extern fn Browser fx_session_browser_create(Transport transport, ulong protocol);
extern fn void fx_session_browser_destroy(Browser b);
extern fn void fx_session_browser_search(Browser b, ulong now, Address* to);
extern fn void fx_session_browser_ask(Browser b, Address* to);
extern fn void fx_session_browser_update(Browser b, ulong now);
extern fn usz fx_session_browser_count(Browser b);
extern fn Found* fx_session_browser_found(Browser b, usz index);

extern fn NatConfig fx_session_nat_config_default();
extern fn Nat fx_session_nat_create(Transport inner, Address* rendezvous, ulong protocol, NatConfig* config, ulong seed);
extern fn void fx_session_nat_destroy(Nat n);
extern fn Transport fx_session_nat_transport(Nat n);
extern fn void fx_session_nat_register(Nat n, ulong now, ZString name, ZString info, ushort players, ushort most);
extern fn void fx_session_nat_unregister(Nat n);
extern fn bool fx_session_nat_id(Nat n, ulong* id, Address* public_address);
extern fn void fx_session_nat_search(Nat n);
extern fn usz fx_session_nat_count(Nat n);
extern fn Found* fx_session_nat_found(Nat n, usz index);
extern fn void fx_session_nat_introduce(Nat n, ulong now, ulong id);
extern fn bool fx_session_nat_direct(Nat n, Address* out);
extern fn bool fx_session_nat_gone(Nat n);
extern fn void fx_session_nat_update(Nat n, ulong now);
extern fn Address fx_session_relayed(ulong id);
extern fn bool fx_session_is_relayed(Address* address);

extern fn RendezvousConfig fx_session_rendezvous_config_default();
extern fn Rendezvous fx_session_rendezvous_create(Transport transport, RendezvousConfig* config, ulong seed);
extern fn void fx_session_rendezvous_destroy(Rendezvous r);
extern fn void fx_session_rendezvous_update(Rendezvous r, ulong now);
extern fn usz fx_session_rendezvous_servers(Rendezvous r, ulong protocol);
extern fn usz fx_session_rendezvous_links(Rendezvous r);
extern fn ulong fx_session_rendezvous_relayed(Rendezvous r);
extern fn ulong fx_session_rendezvous_dropped(Rendezvous r);

<* An error code of the core's, as a fault. *>
fn void? check(CInt error)
{
	switch (error)
	{
		case 0: return;
		case 1: return TOO_LARGE~;
		case 2: return QUEUE_FULL~;
		case 3: return OUT_OF_MEMORY~;
		case 4: return NOT_CONNECTED~;
		case 5: return FORGED~;
		case 6: return REPLAYED~;
		case 7: return MALFORMED~;
		case 8: return BAD_KEY~;
		default: return SOCKET~;
	}
}

fn ZString reason_name(CInt reason) => fx_session_reason_name(reason);

// --- Addresses and transports ---------------------------------------------------

fn Address ip4(char a, char b, char c, char d, ushort port) => fx_session_address_ip4(a, b, c, d, port);

fn Address? parse(ZString text, ushort port)
{
	Address out;
	if (!fx_session_address_parse(text, port, &out)) return MALFORMED~;
	return out;
}

fn bool Address.equals(&self, Address* other) => fx_session_address_equal(self, other);
fn bool Address.is_ip4(&self) => fx_session_address_is_ip4(self);
fn bool Address.is_relayed(&self) => fx_session_is_relayed(self);
fn Address relayed(ulong id) => fx_session_relayed(id);

fn Udp? udp_open(Address at, bool broadcast = false)
{
	CInt error;
	Udp u = fx_session_udp_open(&at, broadcast, &error);
	if (!u) return SOCKET~;
	return u;
}

fn void Udp.close(self) => fx_session_udp_close(self);
fn ushort Udp.port(self) => fx_session_udp_port(self);
fn Transport Udp.transport(self) => fx_session_udp_transport(self);

fn Network? network(NetworkConditions conditions = {}, ulong seed = 1)
{
	Network n = fx_session_network_create(&conditions, seed);
	if (!n) return OUT_OF_MEMORY~;
	return n;
}

fn void Network.destroy(self) => fx_session_network_destroy(self);
fn void Network.set_conditions(self, NetworkConditions conditions) => fx_session_network_set_conditions(self, &conditions);
fn ulong Network.now(self) => fx_session_network_now(self);
fn void Network.set_now(self, ulong now) => fx_session_network_set_now(self, now);
fn Endpoint Network.endpoint(self, ushort port) => fx_session_network_endpoint(self, port);
fn Endpoint Network.endpoint_behind(self, NatBox box, ushort port) => fx_session_network_endpoint_behind(self, box, port);
fn NatBox Network.nat(self, CInt kind, char a, char b, char c, char d) => fx_session_network_nat(self, kind, a, b, c, d);
fn Address Endpoint.address(self) => fx_session_endpoint_address(self);
fn Transport Endpoint.transport(self) => fx_session_endpoint_transport(self);

fn void Transport.send_to(&self, Address* to, char[] data) => self.send(self.self, to, data.ptr, data.len);

// --- Sealing --------------------------------------------------------------------

fn void random(char[] out) => fx_session_random(out.ptr, out.len);

fn char[32] public_key(char[32]* secret_key)
{
	char[32] out;
	fx_session_public_key(&out, secret_key);
	return out;
}

<* message sealed into out, as long as it and a tag. *>
fn void seal(char[] out, char[] message, char[] header, ulong number, char[32]* key)
{
	assert(out.len >= message.len + TAG_LENGTH);
	fx_session_seal(out.ptr, message.ptr, message.len, header.ptr, header.len, number, key);
}

<* What sealed says, into out: its bytes; FORGED if anything was changed. *>
fn char[]? open(char[] out, char[] sealed, char[] header, ulong number, char[32]* key)
{
	if (sealed.len < TAG_LENGTH) return FORGED~;
	assert(out.len >= sealed.len - TAG_LENGTH);
	check(fx_session_open(out.ptr, sealed.ptr, sealed.len, header.ptr, header.len, number, key))!;
	return out[:sealed.len - TAG_LENGTH];
}

// --- Bits -----------------------------------------------------------------------

fn Bits bits_writer(char[] buffer) => fx_session_bits_writer(buffer.ptr, buffer.len);
fn Bits bits_reader(char[] data) => fx_session_bits_reader(data.ptr, data.len);
fn void Bits.write(&self, ulong value, uint count) => fx_session_bits_write(self, value, count);
fn void Bits.write_bool(&self, bool value) => fx_session_bits_write_bool(self, value);
fn void Bits.write_varint(&self, ulong value) => fx_session_bits_write_varint(self, value);
fn void Bits.write_quantized(&self, float value, float min, float max, float step) => fx_session_bits_write_quantized(self, value, min, max, step);
fn void Bits.write_angle(&self, float radians) => fx_session_bits_write_angle(self, radians);
fn void Bits.write_bytes(&self, char[] data) => fx_session_bits_write_bytes(self, data.ptr, data.len);
fn char[] Bits.written(&self) => self.data[:fx_session_bits_used(self)];
fn ulong Bits.read(&self, uint count) => fx_session_bits_read(self, count);
fn bool Bits.read_bool(&self) => fx_session_bits_read_bool(self);
fn ulong Bits.read_varint(&self) => fx_session_bits_read_varint(self);
fn float Bits.read_quantized(&self, float min, float max, float step) => fx_session_bits_read_quantized(self, min, max, step);
fn float Bits.read_angle(&self) => fx_session_bits_read_angle(self);
fn char[] Bits.read_bytes(&self, char[] out, usz most) => out[:fx_session_bits_read_bytes(self, out.ptr, out.len, most)];
fn bool Bits.done(&self) => fx_session_bits_done(self);

// --- Servers and clients --------------------------------------------------------

fn char[] Event.data(&self) => self.data_ptr ? self.data_ptr[:self.len] : (char[]){};
fn char[] Message.data(&self) => self.data_ptr ? self.data_ptr[:self.len] : (char[]){};

fn ConnectionConfig connection_config() => fx_session_connection_config_default();

fn ServerConfig server_config(ulong protocol)
{
	ServerConfig c;
	fx_session_server_config_default(&c, protocol);
	return c;
}

fn Server? server(Transport transport, ServerConfig* config)
{
	Server s = fx_session_server_create(transport, config);
	if (!s) return OUT_OF_MEMORY~;
	return s;
}

fn void Server.destroy(self) => fx_session_server_destroy(self);
fn void Server.close(self, ulong now) => fx_session_server_close(self, now);
fn void Server.describe(self, ZString name, ZString info) => fx_session_server_describe(self, name, info);
fn ushort Server.clients(self) => fx_session_server_clients(self);
fn ulong Server.refused(self) => fx_session_server_refused(self);
fn void? Server.send(self, ushort client, CInt channel, char[] data) => check(fx_session_server_send(self, client, channel, data.ptr, data.len));
fn void Server.broadcast(self, CInt channel, char[] data) => fx_session_server_broadcast(self, channel, data.ptr, data.len);
fn void Server.kick(self, ulong now, ushort client) => fx_session_server_kick(self, now, client);
fn void Server.update(self, ulong now) => fx_session_server_update(self, now);
fn bool Server.next(self, Event* out) => fx_session_server_next(self, out);
fn bool Server.stats(self, ushort client, Stats* out) => fx_session_server_stats(self, client, out);

fn Address? Server.address_of(self, ushort client)
{
	Address a;
	if (!fx_session_server_address_of(self, client, &a)) return NOT_CONNECTED~;
	return a;
}

fn char[32] Server.public_key(self)
{
	char[32] out;
	fx_session_server_public_key(self, &out);
	return out;
}

fn ClientConfig client_config(ulong protocol)
{
	ClientConfig c;
	fx_session_client_config_default(&c, protocol);
	return c;
}

fn Client? client(Transport transport, ClientConfig* config)
{
	Client c = fx_session_client_create(transport, config);
	if (!c) return OUT_OF_MEMORY~;
	return c;
}

fn void Client.destroy(self) => fx_session_client_destroy(self);
fn void Client.set_server_key(self, char[32]* key) => fx_session_client_set_server_key(self, key ? (char*)key : null);
fn void? Client.connect(self, ulong now, Address address, char[] hello) => check(fx_session_client_connect(self, now, &address, hello.ptr, hello.len));
fn void Client.disconnect(self, ulong now) => fx_session_client_disconnect(self, now);
fn void? Client.send(self, CInt channel, char[] data) => check(fx_session_client_send(self, channel, data.ptr, data.len));
fn void Client.update(self, ulong now) => fx_session_client_update(self, now);
fn bool Client.next(self, Event* out) => fx_session_client_next(self, out);
fn CInt Client.state(self) => fx_session_client_get_state(self);
fn ushort Client.slot(self) => fx_session_client_slot(self);
fn bool Client.stats(self, Stats* out) => fx_session_client_stats(self, out);

// --- Finding servers ------------------------------------------------------------

fn String Found.name_text(&self) => ((ZString)&self.name).str_view();
fn String Found.info_text(&self) => ((ZString)&self.info).str_view();

fn Browser? browser(Transport transport, ulong protocol)
{
	Browser b = fx_session_browser_create(transport, protocol);
	if (!b) return OUT_OF_MEMORY~;
	return b;
}

fn void Browser.destroy(self) => fx_session_browser_destroy(self);
fn void Browser.search(self, ulong now, Address to) => fx_session_browser_search(self, now, &to);
fn void Browser.ask(self, Address to) => fx_session_browser_ask(self, &to);
fn void Browser.update(self, ulong now) => fx_session_browser_update(self, now);
fn Found[] Browser.found(self) => fx_session_browser_count(self) ? fx_session_browser_found(self, 0)[:fx_session_browser_count(self)] : (Found[]){};

fn Nat? nat(Transport inner, Address rendezvous, ulong protocol, ulong seed = 1)
{
	NatConfig config = fx_session_nat_config_default();
	Nat n = fx_session_nat_create(inner, &rendezvous, protocol, &config, seed);
	if (!n) return OUT_OF_MEMORY~;
	return n;
}

fn void Nat.destroy(self) => fx_session_nat_destroy(self);
fn Transport Nat.transport(self) => fx_session_nat_transport(self);
fn void Nat.register(self, ulong now, ZString name, ZString info, ushort players, ushort most) => fx_session_nat_register(self, now, name, info, players, most);
fn void Nat.unregister(self) => fx_session_nat_unregister(self);
fn void Nat.search(self) => fx_session_nat_search(self);
fn Found[] Nat.found(self) => fx_session_nat_count(self) ? fx_session_nat_found(self, 0)[:fx_session_nat_count(self)] : (Found[]){};
fn void Nat.introduce(self, ulong now, ulong id) => fx_session_nat_introduce(self, now, id);
fn bool Nat.gone(self) => fx_session_nat_gone(self);
fn void Nat.update(self, ulong now) => fx_session_nat_update(self, now);

fn ulong? Nat.id(self)
{
	ulong id;
	if (!fx_session_nat_id(self, &id, null)) return NOT_CONNECTED~;
	return id;
}

fn Address? Nat.direct(self)
{
	Address a;
	if (!fx_session_nat_direct(self, &a)) return NOT_CONNECTED~;
	return a;
}

fn Rendezvous? rendezvous(Transport transport, ulong seed = 1)
{
	RendezvousConfig config = fx_session_rendezvous_config_default();
	Rendezvous r = fx_session_rendezvous_create(transport, &config, seed);
	if (!r) return OUT_OF_MEMORY~;
	return r;
}

fn void Rendezvous.destroy(self) => fx_session_rendezvous_destroy(self);
fn void Rendezvous.update(self, ulong now) => fx_session_rendezvous_update(self, now);
fn usz Rendezvous.servers(self, ulong protocol = 0) => fx_session_rendezvous_servers(self, protocol);
fn ulong Rendezvous.relayed(self) => fx_session_rendezvous_relayed(self);
