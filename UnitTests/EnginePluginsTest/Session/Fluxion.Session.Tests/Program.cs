// SPDX-License-Identifier: MIT OR Apache-2.0
using System.Text;
using Fluxion.Session;

static class Program
{
    const ulong Protocol = 0xF1C50001, Ms = 1_000_000;
    static int checks;

    static void Check(bool condition, string what)
    {
        checks++;
        if (!condition) throw new Exception("check failed: " + what);
    }

    static void Addresses()
    {
        var a = Address.Parse("192.168.1.20", 27015);
        Check(a.IsIp4 && a == Address.Ip4(192, 168, 1, 20, 27015) && a.ToString() == "192.168.1.20:27015", "an IPv4 address");
        Check(!Address.Parse("::1", 5).IsIp4 && Address.Relayed(42).IsRelayed, "IPv6 and relayed");
        try { Address.Parse("no address", 1); Check(false, "a bad address refused"); }
        catch (SessionException e) { Check(e.Error == SessionError.Malformed, "a bad address refused"); }
    }

    static void BitsThereAndBack()
    {
        Span<byte> buffer = stackalloc byte[64];
        var w = new Bits(buffer);
        w.Write(5, 3);
        w.WriteVarint(300);
        w.WriteQuantized(12.34f, -100, 100, 1f / 16);
        w.WriteAngle(MathF.PI / 2);
        w.WriteBytes("hello"u8);
        Check(!w.Failed, "written");
        var r = new Bits(w.Written);
        Check(r.Read(3) == 5 && r.ReadVarint() == 300, "values back");
        float q = r.ReadQuantized(-100, 100, 1f / 16);
        Check(q > 12.3f && q < 12.4f, "quantized back");
        Check(MathF.Abs(r.ReadAngle() - MathF.PI / 2) < 0.001f, "an angle back");
        Span<byte> o = stackalloc byte[16];
        Check(o[..r.ReadBytes(o, 16)].SequenceEqual("hello"u8) && r.Done, "bytes back");

        var small = new Bits(stackalloc byte[1]);
        small.Write(0xffff, 16);
        Check(small.Failed, "out of room");
    }

    static void Sealed()
    {
        Span<byte> key = stackalloc byte[32];
        Seal.Random(key);
        var message = "a message"u8;
        Span<byte> sealedBytes = stackalloc byte[message.Length + Seal.TagLength];
        Seal.Close(sealedBytes, message, "head"u8, 7, key);
        Span<byte> opened = stackalloc byte[message.Length];
        Check(opened[..Seal.Open(opened, sealedBytes, "head"u8, 7, key)].SequenceEqual(message), "opened");
        try { Seal.Open(opened, sealedBytes, "head"u8, 8, key); Check(false, "another number refused"); }
        catch (SessionException e) { Check(e.Error == SessionError.Forged, "another number refused"); }
        Check(Seal.PublicKey(new byte[32]).Length == 32, "a public key");
    }

    static void AClientJoins()
    {
        using var network = new Network(latencyNs: 5 * Ms, loss: 0.05f, seed: 7);
        var serverEnd = network.Endpoint(27015);
        using var server = new Server(serverEnd.Transport, Protocol, maxClients: 4, name: "C#", info: "map");
        using var client = new Client(network.Endpoint(40000).Transport, Protocol, serverKey: server.PublicKey);
        client.Connect(network.Now, serverEnd.Address, "csharp");
        string? hello = null;
        var got = new List<string>();
        for (int t = 0; t < 300 && got.Count < 20; t++)
        {
            ulong now = network.Now += 16 * Ms;
            server.Update(now);
            client.Update(now);
            while (server.Next(out var e))
            {
                if (e.Kind != EventKind.Connected) continue;
                hello = Encoding.UTF8.GetString(e.Data);
                for (int i = 0; i < 20; i++) server.Send(e.Client, Channel.Reliable, Encoding.UTF8.GetBytes("m" + i));
            }
            while (client.Next(out var e))
                if (e.Kind == EventKind.Message) got.Add(Encoding.UTF8.GetString(e.Data));
        }
        Check(hello == "csharp" && client.State == ClientState.Connected && server.Clients == 1, "joined");
        Check(got.SequenceEqual(Enumerable.Range(0, 20).Select(i => "m" + i)), "reliable, in order, through loss");
        Check(server.AddressOf(client.Slot) == Address.Ip4(127, 0, 0, 1, 40000) && client.Stats is { SentPackets: > 0 }, "the server knows the client");

        using var browser = new Browser(network.Endpoint(50000).Transport, Protocol);
        network.SetConditions(latencyNs: 5 * Ms);
        browser.Search(network.Now, serverEnd.Address);
        for (int t = 0; t < 3; t++)
        {
            ulong now = network.Now += 5 * Ms;
            server.Update(now);
            browser.Update(now);
        }
        var found = browser.Found;
        Check(found.Count == 1 && found[0] is { Name: "C#", Info: "map", Players: 1, Most: 4 }, "found on the LAN");

        client.Disconnect(network.Now);
        bool left = false;
        for (int t = 0; t < 10 && !left; t++)
        {
            ulong now = network.Now += 16 * Ms;
            server.Update(now);
            while (server.Next(out var e)) left |= e.Kind == EventKind.Disconnected && e.Reason == Reason.Left;
        }
        Check(left && server.Clients == 0, "left");
    }

    static void RelayedBetweenNats()
    {
        using var network = new Network(latencyNs: 15 * Ms);
        var rvEnd = network.Endpoint(27000);
        using var rv = new Rendezvous(rvEnd.Transport);
        var serverEnd = network.Endpoint(27015, network.Nat(NatKind.Symmetric, 198, 51, 100, 1));
        var playerEnd = network.Endpoint(40000, network.Nat(NatKind.Symmetric, 203, 0, 113, 1));
        using var serverNat = new Nat(serverEnd.Transport, rvEnd.Address, Protocol, 2);
        using var playerNat = new Nat(playerEnd.Transport, rvEnd.Address, Protocol, 3);
        using var server = new Server(serverNat.Transport, Protocol);
        using var player = new Client(playerNat.Transport, Protocol);
        serverNat.Register(network.Now, "Teszt", "", 0, 8);
        bool joined = false;
        for (int t = 0; t < 200 && !joined; t++)
        {
            ulong now = network.Now += 16 * Ms;
            rv.Update(now);
            serverNat.Update(now);
            playerNat.Update(now);
            server.Update(now);
            player.Update(now);
            if (t == 10) playerNat.Search();
            if (t == 20)
            {
                var found = playerNat.Found;
                Check(found.Count == 1 && found[0].Name == "Teszt" && found[0].Id == serverNat.Id, "listed by the rendezvous");
                player.Connect(now, Address.Relayed(found[0].Id), "player");
            }
            while (server.Next(out _)) { }
            while (player.Next(out var e)) joined |= e.Kind == EventKind.Connected;
        }
        Check(joined && rv.Relayed > 0 && rv.Servers(Protocol) == 1, "joined through the rendezvous");
        Check(server.AddressOf(player.Slot) is { IsRelayed: true }, "relayed");
    }

    static void OverUdp()
    {
        using var serverSocket = new Udp(Address.Ip4(127, 0, 0, 1, 0));
        using var clientSocket = new Udp(Address.Ip4(127, 0, 0, 1, 0));
        using var server = new Server(serverSocket.Transport, Protocol);
        using var client = new Client(clientSocket.Transport, Protocol);
        client.Connect(0, Address.Ip4(127, 0, 0, 1, serverSocket.Port), "udp");
        var clock = System.Diagnostics.Stopwatch.StartNew();
        string? echoed = null;
        while (echoed == null && clock.ElapsedMilliseconds < 3000)
        {
            ulong now = (ulong)clock.Elapsed.Ticks * 100;
            server.Update(now);
            client.Update(now);
            while (server.Next(out var e))
                if (e.Kind == EventKind.Message) server.Send(e.Client, Channel.Reliable, e.Data);
            while (client.Next(out var e))
            {
                if (e.Kind == EventKind.Connected) client.Send(Channel.Reliable, "echo"u8);
                if (e.Kind == EventKind.Message) echoed = Encoding.UTF8.GetString(e.Data);
            }
            Thread.Sleep(1);
        }
        Check(echoed == "echo", "an echo over UDP");
    }

    static int Main()
    {
        Check(Library.AbiVersion == 1, "abi");
        Addresses();
        BitsThereAndBack();
        Sealed();
        AClientJoins();
        RelayedBetweenNats();
        OverUdp();
        Console.WriteLine($"Fluxion.Session: {checks} checks passed");
        return 0;
    }
}
