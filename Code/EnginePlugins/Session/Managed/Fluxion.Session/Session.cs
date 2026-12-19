// SPDX-License-Identifier: MIT OR Apache-2.0
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Fluxion.Session;

public static class Library
{
    /// <summary>The C core's ABI version: 1 for this layer.</summary>
    public static uint AbiVersion => Native.fx_session_abi_version();
}

/// <summary>Why a call failed (fx_session_error).</summary>
public enum SessionError { Ok, TooLarge, QueueFull, OutOfMemory, NotConnected, Forged, Replayed, Malformed, BadKey, Socket }

/// <summary>Why a session ended (fx_session_reason).</summary>
public enum Reason { None, Left, Kicked, TimedOut, ServerClosed, Broken, Full, Refused }

/// <summary>Unreliable: arrives or not. Sequenced: never after a newer one. Reliable: once, in order.</summary>
public enum Channel { Unreliable, Sequenced, Reliable }

public enum EventKind { None, Connected, Disconnected, Message }

public enum ClientState { Disconnected, Requesting, Responding, Connected }

public enum NatKind { FullCone, Restricted, Symmetric }

public sealed class SessionException(SessionError error) : Exception("fluxion session: " + error)
{
    public SessionError Error { get; } = error;

    internal static void Check(int error)
    {
        if (error != 0) throw new SessionException((SessionError)error);
    }
}

/// <summary>An address and its port: IPv6 bytes, an IPv4 one mapped (fx_session_address).</summary>
[StructLayout(LayoutKind.Sequential)]
public unsafe struct Address : IEquatable<Address>
{
    private fixed byte ip[16];
    public ushort Port;

    public static Address Ip4(byte a, byte b, byte c, byte d, ushort port) => Native.fx_session_address_ip4(a, b, c, d, port);

    public static Address Parse(string text, ushort port)
    {
        Address a;
        if (Native.fx_session_address_parse(text, port, &a) == 0) throw new SessionException(SessionError.Malformed);
        return a;
    }

    /// <summary>The address server id is joined at through a rendezvous.</summary>
    public static Address Relayed(ulong id) => Native.fx_session_relayed(id);

    public readonly bool IsIp4 { get { var self = this; return Native.fx_session_address_is_ip4(&self) != 0; } }
    public readonly bool IsRelayed { get { var self = this; return Native.fx_session_is_relayed(&self) != 0; } }
    public readonly byte this[int i] => i is >= 0 and < 16 ? ip[i] : throw new IndexOutOfRangeException();

    public readonly bool Equals(Address other) { var self = this; return Native.fx_session_address_equal(&self, &other) != 0; }
    public override readonly bool Equals(object? o) => o is Address a && Equals(a);
    public override readonly int GetHashCode() { var h = new HashCode(); for (int i = 0; i < 16; i++) h.Add(ip[i]); h.Add(Port); return h.ToHashCode(); }
    public static bool operator ==(Address a, Address b) => a.Equals(b);
    public static bool operator !=(Address a, Address b) => !a.Equals(b);
    public override readonly string ToString()
    {
        if (IsIp4) return $"{ip[12]}.{ip[13]}.{ip[14]}.{ip[15]}:{Port}";
        var b = new byte[16];
        for (int i = 0; i < 16; i++) b[i] = ip[i];
        return $"[{new System.Net.IPAddress(b)}]:{Port}";
    }
}

/// <summary>Where datagrams go and come from: a socket's, a network in memory's, a NAT's (fx_session_transport).</summary>
[StructLayout(LayoutKind.Sequential)]
public unsafe struct Transport
{
    internal void* Self;
    internal nint Send, Receive;
}

[StructLayout(LayoutKind.Sequential)]
public struct ConnectionConfig
{
    public uint Rate;
    public ulong TimeoutNs, KeepaliveNs;
    public uint MaxMessage, MaxQueued;

    public static ConnectionConfig Default => Native.fx_session_connection_config_default();
}

[StructLayout(LayoutKind.Sequential)]
public struct Stats
{
    public ulong SentPackets, SentBytes, ReceivedPackets, ReceivedBytes, LostPackets, DroppedMessages, RefusedPackets;
    public double RttNs;
    public float Loss;
    public uint Queued;
}

/// <summary>What happened: a joining (Data its hello), a going, a message. Data is good until the next Next.</summary>
public readonly ref struct Event
{
    public EventKind Kind { get; init; }
    public Channel Channel { get; init; }
    public Reason Reason { get; init; }
    public ushort Client { get; init; }
    public ReadOnlySpan<byte> Data { get; init; }

    internal static unsafe Event From(Native.Event e) => new()
    {
        Kind = (EventKind)e.Kind, Channel = (Channel)e.Channel, Reason = (Reason)e.Reason, Client = e.Client,
        Data = e.Data == null ? default : new(e.Data, checked((int)e.Len)),
    };
}

/// <summary>A server found, on a LAN or by a rendezvous.</summary>
public readonly record struct Found(Address Address, ulong Id, ulong PingNs, ushort Players, ushort Most, string Name, string Info)
{
    internal static unsafe Found From(Native.Found* f) => new(f->Address, f->Id, f->PingNs, f->Players, f->Most,
        Marshal.PtrToStringUTF8((nint)f->Name) ?? "", Marshal.PtrToStringUTF8((nint)f->Info) ?? "");
}

/// <summary>Sealing, as the sessions seal: ChaCha20-Poly1305 under a packet's number.</summary>
public static unsafe class Seal
{
    public const int TagLength = 16;

    public static void Random(Span<byte> out_) { fixed (byte* p = out_) Native.fx_session_random(p, (nuint)out_.Length); }

    public static byte[] PublicKey(ReadOnlySpan<byte> secretKey)
    {
        if (secretKey.Length != 32) throw new ArgumentException("32 bytes", nameof(secretKey));
        var o = new byte[32];
        fixed (byte* s = secretKey) fixed (byte* p = o) Native.fx_session_public_key(p, s);
        return o;
    }

    /// <summary>message sealed into output, as long as it and a tag.</summary>
    public static void Close(Span<byte> output, ReadOnlySpan<byte> message, ReadOnlySpan<byte> header, ulong number, ReadOnlySpan<byte> key)
    {
        if (output.Length < message.Length + TagLength || key.Length != 32) throw new ArgumentException("room for the tag, and a 32-byte key");
        fixed (byte* o = output) fixed (byte* m = message) fixed (byte* h = header) fixed (byte* k = key)
            Native.fx_session_seal(o, m, (nuint)message.Length, h, (nuint)header.Length, number, k);
    }

    /// <summary>What sealed says, into output: its length. Throws Forged if anything was changed.</summary>
    public static int Open(Span<byte> output, ReadOnlySpan<byte> sealedBytes, ReadOnlySpan<byte> header, ulong number, ReadOnlySpan<byte> key)
    {
        if (sealedBytes.Length < TagLength) throw new SessionException(SessionError.Forged);
        if (output.Length < sealedBytes.Length - TagLength || key.Length != 32) throw new ArgumentException("room for the message, and a 32-byte key");
        fixed (byte* o = output) fixed (byte* s = sealedBytes) fixed (byte* h = header) fixed (byte* k = key)
            SessionException.Check(Native.fx_session_open(o, s, (nuint)sealedBytes.Length, h, (nuint)header.Length, number, k));
        return sealedBytes.Length - TagLength;
    }
}

/// <summary>Values of 1 to 64 bits over a span, a writer's or a reader's: Failed once it ran out.</summary>
public unsafe ref struct Bits
{
    private Native.Bits state;
    private readonly Span<byte> span;

    public Bits(Span<byte> buffer) { span = buffer; state.Len = (nuint)buffer.Length; }
    public Bits(ReadOnlySpan<byte> data) { span = MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(data), data.Length); state.Len = (nuint)data.Length; }

    public readonly bool Failed => state.Failed != 0;
    public readonly int Used => (int)((state.At + 7) / 8);
    public readonly ReadOnlySpan<byte> Written => span[..Used];
    public readonly bool Done => !Failed && Used == span.Length;

    public void Write(ulong value, int count) { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) Native.fx_session_bits_write(s, value, (uint)count); } }
    public void WriteBool(bool value) => Write(value ? 1u : 0u, 1);
    public void WriteVarint(ulong value) { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) Native.fx_session_bits_write_varint(s, value); } }
    public void WriteQuantized(float value, float min, float max, float step) { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) Native.fx_session_bits_write_quantized(s, value, min, max, step); } }
    public void WriteAngle(float radians) { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) Native.fx_session_bits_write_angle(s, radians); } }
    public void WriteBytes(ReadOnlySpan<byte> data) { fixed (byte* p = span) fixed (byte* d = data) { state.Data = p; fixed (Native.Bits* s = &state) Native.fx_session_bits_write_bytes(s, d, (nuint)data.Length); } }

    public ulong Read(int count) { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) return Native.fx_session_bits_read(s, (uint)count); } }
    public bool ReadBool() => Read(1) == 1;
    public ulong ReadVarint() { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) return Native.fx_session_bits_read_varint(s); } }
    public float ReadQuantized(float min, float max, float step) { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) return Native.fx_session_bits_read_quantized(s, min, max, step); } }
    public float ReadAngle() { fixed (byte* p = span) { state.Data = p; fixed (Native.Bits* s = &state) return Native.fx_session_bits_read_angle(s); } }

    /// <summary>Bytes WriteBytes wrote, no more than most, into output: their length.</summary>
    public int ReadBytes(Span<byte> output, int most)
    {
        fixed (byte* p = span) fixed (byte* o = output) { state.Data = p; fixed (Native.Bits* s = &state) return (int)Native.fx_session_bits_read_bytes(s, o, (nuint)output.Length, (nuint)most); }
    }
}

/// <summary>A UDP socket that never waits.</summary>
public sealed unsafe class Udp : IDisposable
{
    private void* handle;

    /// <summary>Port 0 for any free one.</summary>
    public Udp(Address at, bool broadcast = false)
    {
        int error;
        handle = Native.fx_session_udp_open(&at, (byte)(broadcast ? 1 : 0), &error);
        if (handle == null) throw new SessionException((SessionError)error);
    }

    public ushort Port => Native.fx_session_udp_port(Handle);
    public Transport Transport => Native.fx_session_udp_transport(Handle);
    private void* Handle => handle != null ? handle : throw new ObjectDisposedException(nameof(Udp));
    public void Dispose() { if (handle != null) Native.fx_session_udp_close(handle); handle = null; }
}

/// <summary>A network in memory, for tests: latency, jitter, loss, doubling, and NATs; its time set by the test.</summary>
public sealed unsafe class Network : IDisposable
{
    private void* handle;

    public Network(ulong latencyNs = 0, ulong jitterNs = 0, float loss = 0, float duplicate = 0, ulong seed = 1)
    {
        var c = new Native.Conditions { LatencyNs = latencyNs, JitterNs = jitterNs, Loss = loss, Duplicate = duplicate };
        handle = Native.fx_session_network_create(&c, seed);
        if (handle == null) throw new OutOfMemoryException();
    }

    public ulong Now { get => Native.fx_session_network_now(Handle); set => Native.fx_session_network_set_now(Handle, value); }

    public void SetConditions(ulong latencyNs = 0, ulong jitterNs = 0, float loss = 0, float duplicate = 0)
    {
        var c = new Native.Conditions { LatencyNs = latencyNs, JitterNs = jitterNs, Loss = loss, Duplicate = duplicate };
        Native.fx_session_network_set_conditions(Handle, &c);
    }

    /// <summary>An endpoint at 127.0.0.1:port; behind a NAT, at 10.0.0.1:port inside it.</summary>
    public Endpoint Endpoint(ushort port, NatBox? behind = null) =>
        new(behind is null ? Native.fx_session_network_endpoint(Handle, port) : Native.fx_session_network_endpoint_behind(Handle, behind.Value.Handle, port), this);

    public NatBox Nat(NatKind kind, byte a, byte b, byte c, byte d) => new(Native.fx_session_network_nat(Handle, (int)kind, a, b, c, d));

    internal void* Handle => handle != null ? handle : throw new ObjectDisposedException(nameof(Network));
    public void Dispose() { if (handle != null) Native.fx_session_network_destroy(handle); handle = null; }
}

public readonly unsafe struct NatBox
{
    internal readonly void* Handle;
    internal NatBox(void* h) => Handle = h;
}

/// <summary>An endpoint of a Network, alive as long as the network.</summary>
public sealed unsafe class Endpoint
{
    private readonly void* handle;
    private readonly Network network;
    internal Endpoint(void* h, Network n) { handle = h; network = n; }

    public Address Address { get { _ = network.Handle; return Native.fx_session_endpoint_address(handle); } }
    public Transport Transport { get { _ = network.Handle; return Native.fx_session_endpoint_transport(handle); } }
}

/// <summary>Clients in slots; each tick Update, then Next until false.</summary>
public sealed unsafe class Server : IDisposable
{
    private void* handle;

    /// <summary>name non-null: a LAN search is answered with it and info. secretKey: 32 bytes kept from run to run.</summary>
    public Server(Transport transport, ulong protocol, ushort maxClients = 16, ConnectionConfig? connection = null, ReadOnlySpan<byte> secretKey = default,
        uint maxHandshakesPerSecond = 200, string? name = null, string? info = null)
    {
        Native.ServerConfig c;
        Native.fx_session_server_config_default(&c, protocol);
        c.MaxClients = maxClients;
        if (connection is { } cc) c.Connection = cc;
        c.MaxHandshakesPerSecond = maxHandshakesPerSecond;
        if (secretKey.Length != 0 && secretKey.Length != 32) throw new ArgumentException("32 bytes", nameof(secretKey));
        fixed (byte* key = secretKey)
        {
            c.SecretKey = secretKey.Length == 0 ? null : key;
            handle = Native.fx_session_server_create(transport, &c);
        }
        if (handle == null) throw new SessionException(SessionError.OutOfMemory);
        if (name != null) Describe(name, info ?? "");
    }

    public void Describe(string name, string info) => Native.fx_session_server_describe(Handle, name, info);
    public ushort Clients => Native.fx_session_server_clients(Handle);
    public ulong Refused => Native.fx_session_server_refused(Handle);

    public byte[] PublicKey { get { var k = new byte[32]; fixed (byte* p = k) Native.fx_session_server_public_key(Handle, p); return k; } }

    public Address? AddressOf(ushort client) { Address a; return Native.fx_session_server_address_of(Handle, client, &a) != 0 ? a : null; }
    public Stats? StatsOf(ushort client) { Stats s; return Native.fx_session_server_stats(Handle, client, &s) != 0 ? s : null; }

    public void Send(ushort client, Channel channel, ReadOnlySpan<byte> data)
    {
        fixed (byte* p = data) SessionException.Check(Native.fx_session_server_send(Handle, client, (int)channel, p, (nuint)data.Length));
    }

    public void Broadcast(Channel channel, ReadOnlySpan<byte> data) { fixed (byte* p = data) Native.fx_session_server_broadcast(Handle, (int)channel, p, (nuint)data.Length); }
    public void Kick(ulong now, ushort client) => Native.fx_session_server_kick(Handle, now, client);
    public void Close(ulong now) => Native.fx_session_server_close(Handle, now);
    public void Update(ulong now) => Native.fx_session_server_update(Handle, now);

    public bool Next(out Event e)
    {
        Native.Event n;
        bool got = Native.fx_session_server_next(Handle, &n) != 0;
        e = got ? Event.From(n) : default;
        return got;
    }

    private void* Handle => handle != null ? handle : throw new ObjectDisposedException(nameof(Server));
    public void Dispose() { if (handle != null) Native.fx_session_server_destroy(handle); handle = null; }
}

/// <summary>Joins one server; each tick Update, then Next until false.</summary>
public sealed unsafe class Client : IDisposable
{
    private void* handle;

    public Client(Transport transport, ulong protocol, ConnectionConfig? connection = null, ReadOnlySpan<byte> serverKey = default, ulong joinTimeoutNs = 5_000_000_000)
    {
        Native.ClientConfig c;
        Native.fx_session_client_config_default(&c, protocol);
        if (connection is { } cc) c.Connection = cc;
        c.JoinTimeoutNs = joinTimeoutNs;
        handle = Native.fx_session_client_create(transport, &c);
        if (handle == null) throw new SessionException(SessionError.OutOfMemory);
        if (serverKey.Length != 0) SetServerKey(serverKey);
    }

    /// <summary>The server's public key to insist on from the next Connect; empty for any.</summary>
    public void SetServerKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 0 && key.Length != 32) throw new ArgumentException("32 bytes", nameof(key));
        fixed (byte* k = key) Native.fx_session_client_set_server_key(Handle, key.Length == 0 ? null : k);
    }

    public void Connect(ulong now, Address server, ReadOnlySpan<byte> hello)
    {
        fixed (byte* h = hello) SessionException.Check(Native.fx_session_client_connect(Handle, now, &server, h, (nuint)hello.Length));
    }

    public void Connect(ulong now, Address server, string hello) => Connect(now, server, Encoding.UTF8.GetBytes(hello));
    public void Disconnect(ulong now) => Native.fx_session_client_disconnect(Handle, now);

    public void Send(Channel channel, ReadOnlySpan<byte> data)
    {
        fixed (byte* p = data) SessionException.Check(Native.fx_session_client_send(Handle, (int)channel, p, (nuint)data.Length));
    }

    public void Update(ulong now) => Native.fx_session_client_update(Handle, now);
    public ClientState State => (ClientState)Native.fx_session_client_get_state(Handle);
    public ushort Slot => Native.fx_session_client_slot(Handle);
    public Stats? Stats { get { Stats s; return Native.fx_session_client_stats(Handle, &s) != 0 ? s : null; } }

    public bool Next(out Event e)
    {
        Native.Event n;
        bool got = Native.fx_session_client_next(Handle, &n) != 0;
        e = got ? Event.From(n) : default;
        return got;
    }

    private void* Handle => handle != null ? handle : throw new ObjectDisposedException(nameof(Client));
    public void Dispose() { if (handle != null) Native.fx_session_client_destroy(handle); handle = null; }
}

/// <summary>Finds the servers of a LAN.</summary>
public sealed unsafe class Browser : IDisposable
{
    private void* handle;

    public Browser(Transport transport, ulong protocol)
    {
        handle = Native.fx_session_browser_create(transport, protocol);
        if (handle == null) throw new OutOfMemoryException();
    }

    public void Search(ulong now, Address to) => Native.fx_session_browser_search(Handle, now, &to);
    public void Ask(Address to) => Native.fx_session_browser_ask(Handle, &to);
    public void Update(ulong now) => Native.fx_session_browser_update(Handle, now);

    public IReadOnlyList<Found> Found
    {
        get
        {
            var list = new Found[(int)Native.fx_session_browser_count(Handle)];
            for (int i = 0; i < list.Length; i++) list[i] = Session.Found.From(Native.fx_session_browser_found(Handle, (nuint)i));
            return list;
        }
    }

    private void* Handle => handle != null ? handle : throw new ObjectDisposedException(nameof(Browser));
    public void Dispose() { if (handle != null) Native.fx_session_browser_destroy(handle); handle = null; }
}

/// <summary>A game's way through NATs by a rendezvous: give a Server or Client its Transport.</summary>
public sealed unsafe class Nat : IDisposable
{
    private void* handle;

    public Nat(Transport inner, Address rendezvous, ulong protocol, ulong seed = 1)
    {
        var c = Native.fx_session_nat_config_default();
        handle = Native.fx_session_nat_create(inner, &rendezvous, protocol, &c, seed);
        if (handle == null) throw new OutOfMemoryException();
    }

    public Transport Transport => Native.fx_session_nat_transport(Handle);
    public void Register(ulong now, string name, string info, ushort players, ushort most) => Native.fx_session_nat_register(Handle, now, name, info, players, most);
    public void Unregister() => Native.fx_session_nat_unregister(Handle);
    public ulong? Id { get { ulong id; return Native.fx_session_nat_id(Handle, &id, null) != 0 ? id : null; } }
    public void Search() => Native.fx_session_nat_search(Handle);

    public IReadOnlyList<Found> Found
    {
        get
        {
            var list = new Found[(int)Native.fx_session_nat_count(Handle)];
            for (int i = 0; i < list.Length; i++) list[i] = Session.Found.From(Native.fx_session_nat_found(Handle, (nuint)i));
            return list;
        }
    }

    public void Introduce(ulong now, ulong id) => Native.fx_session_nat_introduce(Handle, now, id);
    public Address? Direct { get { Address a; return Native.fx_session_nat_direct(Handle, &a) != 0 ? a : null; } }
    public bool Gone => Native.fx_session_nat_gone(Handle) != 0;
    public void Update(ulong now) => Native.fx_session_nat_update(Handle, now);

    private void* Handle => handle != null ? handle : throw new ObjectDisposedException(nameof(Nat));
    public void Dispose() { if (handle != null) Native.fx_session_nat_destroy(handle); handle = null; }
}

/// <summary>A rendezvous server: lists servers, introduces players, carries what no NAT lets through.</summary>
public sealed unsafe class Rendezvous : IDisposable
{
    private void* handle;

    public Rendezvous(Transport transport, ulong seed = 1)
    {
        var c = Native.fx_session_rendezvous_config_default();
        handle = Native.fx_session_rendezvous_create(transport, &c, seed);
        if (handle == null) throw new OutOfMemoryException();
    }

    public void Update(ulong now) => Native.fx_session_rendezvous_update(Handle, now);
    public int Servers(ulong protocol = 0) => (int)Native.fx_session_rendezvous_servers(Handle, protocol);
    public int Links => (int)Native.fx_session_rendezvous_links(Handle);
    public ulong Relayed => Native.fx_session_rendezvous_relayed(Handle);
    public ulong Dropped => Native.fx_session_rendezvous_dropped(Handle);

    private void* Handle => handle != null ? handle : throw new ObjectDisposedException(nameof(Rendezvous));
    public void Dispose() { if (handle != null) Native.fx_session_rendezvous_destroy(handle); handle = null; }
}

internal static unsafe partial class Native
{
    private const string Lib = "fluxion_session";

    [StructLayout(LayoutKind.Sequential)] public struct Conditions { public ulong LatencyNs, JitterNs; public float Loss, Duplicate; }
    [StructLayout(LayoutKind.Sequential)] public struct Bits { public byte* Data; public nuint Len, At; public byte Failed; }
    [StructLayout(LayoutKind.Sequential)] public struct Event { public int Kind, Channel, Reason; public ushort Client; public byte* Data; public nuint Len; }
    [StructLayout(LayoutKind.Sequential)]
    public struct ServerConfig
    {
        public ulong Protocol;
        public ushort MaxClients;
        public ConnectionConfig Connection;
        public byte* SecretKey;
        public uint MaxHandshakesPerSecond;
        public byte* Name, Info;
        public uint MaxDatagramsPerUpdate;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct ClientConfig
    {
        public ulong Protocol;
        public ConnectionConfig Connection;
        public byte* ServerKey;
        public ulong JoinTimeoutNs, ResendNs;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct Found
    {
        public Address Address;
        public ulong Id, PingNs;
        public ushort Players, Most;
        public fixed byte Name[65];
        public fixed byte Info[65];
    }
    [StructLayout(LayoutKind.Sequential)] public struct NatConfig { public ulong RegisterEveryNs; public byte Pings; public ulong PingEveryNs, AskEveryNs; }
    [StructLayout(LayoutKind.Sequential)] public struct RendezvousConfig { public ulong ServerTtlNs, LinkTtlNs; public uint MaxServers, MaxLinks; public ulong MaxRelayBytesPerSecond; public uint Page; }

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial uint fx_session_abi_version();
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Address fx_session_address_ip4(byte a, byte b, byte c, byte d, ushort port);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_address_parse(string text, ushort port, Address* o);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_address_equal(Address* a, Address* b);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_address_is_ip4(Address* a);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Address fx_session_relayed(ulong id);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_is_relayed(Address* a);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_udp_open(Address* at, byte broadcast, int* error);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_udp_close(void* u);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ushort fx_session_udp_port(void* u);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Transport fx_session_udp_transport(void* u);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_network_create(Conditions* c, ulong seed);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_network_destroy(void* n);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_network_set_conditions(void* n, Conditions* c);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ulong fx_session_network_now(void* n);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_network_set_now(void* n, ulong now);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_network_endpoint(void* n, ushort port);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_network_endpoint_behind(void* n, void* box, ushort port);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_network_nat(void* n, int kind, byte a, byte b, byte c, byte d);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Address fx_session_endpoint_address(void* e);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Transport fx_session_endpoint_transport(void* e);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_random(byte* o, nuint len);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_public_key(byte* publicKey, byte* secretKey);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_seal(byte* o, byte* m, nuint len, byte* h, nuint hlen, ulong number, byte* key);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial int fx_session_open(byte* o, byte* s, nuint len, byte* h, nuint hlen, ulong number, byte* key);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_bits_write(Bits* w, ulong value, uint count);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_bits_write_varint(Bits* w, ulong value);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_bits_write_quantized(Bits* w, float value, float min, float max, float step);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_bits_write_angle(Bits* w, float radians);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_bits_write_bytes(Bits* w, byte* data, nuint len);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ulong fx_session_bits_read(Bits* r, uint count);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ulong fx_session_bits_read_varint(Bits* r);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial float fx_session_bits_read_quantized(Bits* r, float min, float max, float step);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial float fx_session_bits_read_angle(Bits* r);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial nuint fx_session_bits_read_bytes(Bits* r, byte* o, nuint cap, nuint most);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ConnectionConfig fx_session_connection_config_default();

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_config_default(ServerConfig* c, ulong protocol);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_server_create(Transport t, ServerConfig* c);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_destroy(void* s);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_close(void* s, ulong now);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_describe(void* s, string name, string info);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_public_key(void* s, byte* o);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ushort fx_session_server_clients(void* s);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_server_address_of(void* s, ushort client, Address* o);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_server_stats(void* s, ushort client, Stats* o);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ulong fx_session_server_refused(void* s);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial int fx_session_server_send(void* s, ushort client, int channel, byte* data, nuint len);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_broadcast(void* s, int channel, byte* data, nuint len);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_kick(void* s, ulong now, ushort client);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_server_update(void* s, ulong now);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_server_next(void* s, Event* o);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_client_config_default(ClientConfig* c, ulong protocol);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_client_create(Transport t, ClientConfig* c);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_client_destroy(void* c);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_client_set_server_key(void* c, byte* key);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial int fx_session_client_connect(void* c, ulong now, Address* a, byte* hello, nuint len);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_client_disconnect(void* c, ulong now);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial int fx_session_client_send(void* c, int channel, byte* data, nuint len);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_client_update(void* c, ulong now);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_client_next(void* c, Event* o);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial int fx_session_client_get_state(void* c);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ushort fx_session_client_slot(void* c);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_client_stats(void* c, Stats* o);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_browser_create(Transport t, ulong protocol);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_browser_destroy(void* b);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_browser_search(void* b, ulong now, Address* to);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_browser_ask(void* b, Address* to);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_browser_update(void* b, ulong now);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial nuint fx_session_browser_count(void* b);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Found* fx_session_browser_found(void* b, nuint index);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial NatConfig fx_session_nat_config_default();
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_nat_create(Transport inner, Address* rendezvous, ulong protocol, NatConfig* c, ulong seed);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_nat_destroy(void* n);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Transport fx_session_nat_transport(void* n);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_nat_register(void* n, ulong now, string name, string info, ushort players, ushort most);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_nat_unregister(void* n);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_nat_id(void* n, ulong* id, Address* publicAddress);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_nat_search(void* n);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial nuint fx_session_nat_count(void* n);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial Found* fx_session_nat_found(void* n, nuint index);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_nat_introduce(void* n, ulong now, ulong id);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_nat_direct(void* n, Address* o);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial byte fx_session_nat_gone(void* n);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_nat_update(void* n, ulong now);

    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial RendezvousConfig fx_session_rendezvous_config_default();
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void* fx_session_rendezvous_create(Transport t, RendezvousConfig* c, ulong seed);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_rendezvous_destroy(void* r);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial void fx_session_rendezvous_update(void* r, ulong now);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial nuint fx_session_rendezvous_servers(void* r, ulong protocol);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial nuint fx_session_rendezvous_links(void* r);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ulong fx_session_rendezvous_relayed(void* r);
    [LibraryImport(Lib)][UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])] public static partial ulong fx_session_rendezvous_dropped(void* r);
}
