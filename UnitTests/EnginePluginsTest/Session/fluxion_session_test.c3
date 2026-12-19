// SPDX-License-Identifier: MIT OR Apache-2.0
// The C3 module: bits there and back, a seal, a client joining a server over
// a network in memory, and a session relayed between two NATs. Run with
// `zig build test-c3 -Dc3c=<path>`.
module fluxion::session::tests;
import fluxion::session;
import std::core::test;

const ulong PROTOCOL = 0xF1C50001;
const ulong MS = 1_000_000;

fn void abi() @test
{
	assert(session::fx_session_abi_version() == session::ABI_VERSION);
}

fn void bits_there_and_back() @test
{
	char[64] buffer;
	session::Bits w = session::bits_writer(&buffer);
	w.write(5, 3);
	w.write_varint(300);
	w.write_quantized(12.34f, -100, 100, 1.0f / 16);
	w.write_bytes("hello");
	assert(!w.failed);
	session::Bits r = session::bits_reader(w.written());
	assert(r.read(3) == 5);
	assert(r.read_varint() == 300);
	float q = r.read_quantized(-100, 100, 1.0f / 16);
	assert(q > 12.3f && q < 12.4f);
	char[16] out;
	assert((String)r.read_bytes(&out, 16) == "hello");
	assert(r.done());
}

fn void sealed_and_opened() @test
{
	char[32] key;
	session::random(&key);
	char[64] sealed;
	char[48] opened;
	session::seal(&sealed, "a message", "head", 7, &key);
	assert((String)session::open(&opened, sealed[:9 + 16], "head", 7, &key)!! == "a message");
	assert(@catch(session::open(&opened, sealed[:9 + 16], "head", 8, &key)) == session::FORGED);
}

fn void a_client_joins() @test
{
	session::Network network = session::network({ .latency_ns = 5 * MS })!!;
	defer network.destroy();
	session::Endpoint server_end = network.endpoint(27015);
	session::ServerConfig sc = session::server_config(PROTOCOL);
	sc.name = "C3";
	session::Server server = session::server(server_end.transport(), &sc)!!;
	defer server.destroy();
	session::ClientConfig cc = session::client_config(PROTOCOL);
	session::Client client = session::client(network.endpoint(40000).transport(), &cc)!!;
	defer client.destroy();
	client.connect(network.now(), server_end.address(), "c3")!!;
	bool welcomed;
	String hello;
	for (int t = 0; t < 100 && !welcomed; t++)
	{
		ulong now = network.now() + 16 * MS;
		network.set_now(now);
		server.update(now);
		client.update(now);
		session::Event e;
		while (server.next(&e))
		{
			if (e.kind == session::CONNECTED)
			{
				hello = ((String)e.data()).copy(mem);
				server.send(e.client, session::RELIABLE, "welcome")!!;
			}
		}
		while (client.next(&e))
		{
			if (e.kind == session::MESSAGE) welcomed = (String)e.data() == "welcome";
		}
	}
	assert(welcomed && hello == "c3");
	free(hello);
	assert(server.clients() == 1);

	session::Browser b = session::browser(network.endpoint(50000).transport(), PROTOCOL)!!;
	defer b.destroy();
	b.search(network.now(), server_end.address());
	for (int t = 0; t < 3; t++)
	{
		ulong now = network.now() + 5 * MS;
		network.set_now(now);
		server.update(now);
		b.update(now);
	}
	assert(b.found().len == 1 && b.found()[0].name_text() == "C3" && b.found()[0].players == 1);
}

fn void relayed_between_nats() @test
{
	session::Network network = session::network({ .latency_ns = 15 * MS })!!;
	defer network.destroy();
	session::Endpoint rv_end = network.endpoint(27000);
	session::Rendezvous rv = session::rendezvous(rv_end.transport())!!;
	defer rv.destroy();
	session::Endpoint server_end = network.endpoint_behind(network.nat(session::SYMMETRIC, 198, 51, 100, 1), 27015);
	session::Endpoint player_end = network.endpoint_behind(network.nat(session::SYMMETRIC, 203, 0, 113, 1), 40000);
	session::Nat server_nat = session::nat(server_end.transport(), rv_end.address(), PROTOCOL, 2)!!;
	defer server_nat.destroy();
	session::Nat player_nat = session::nat(player_end.transport(), rv_end.address(), PROTOCOL, 3)!!;
	defer player_nat.destroy();
	session::ServerConfig sc = session::server_config(PROTOCOL);
	session::Server server = session::server(server_nat.transport(), &sc)!!;
	defer server.destroy();
	session::ClientConfig cc = session::client_config(PROTOCOL);
	session::Client player = session::client(player_nat.transport(), &cc)!!;
	defer player.destroy();

	server_nat.register(network.now(), "Teszt", "", 0, 8);
	bool joined;
	for (int t = 0; t < 200 && !joined; t++)
	{
		ulong now = network.now() + 16 * MS;
		network.set_now(now);
		rv.update(now);
		server_nat.update(now);
		player_nat.update(now);
		server.update(now);
		player.update(now);
		if (t == 10) player_nat.search();
		if (t == 20)
		{
			assert(player_nat.found().len == 1 && player_nat.found()[0].name_text() == "Teszt");
			player.connect(now, session::relayed(player_nat.found()[0].id), "player")!!;
		}
		session::Event e;
		while (server.next(&e)) {}
		while (player.next(&e)) joined |= e.kind == session::CONNECTED;
	}
	assert(joined && rv.relayed() > 0);
	assert(server.address_of(player.slot())!!.is_relayed());
}
