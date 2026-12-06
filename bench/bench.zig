// SPDX-License-Identifier: BSD-2-Clause

//! A session's costs, timed: packing a snapshot into bits and reading it
//! back, sealing and opening a datagram, a client joining (the key
//! agreement included), a server's tick with sixteen clients, and a large
//! reliable message carried across.
//!
//!   zig build bench                              timings, printed
//!   zig build bench -- --out session.json        and written as fluxion-bench-v1
//!   zig build bench -- --only tick               the cases whose name has this in it
//!   zig build bench -- --rounds 15               more rounds (9 by default)
//!
//! The sessions run over the network in memory (`transport.Network`), with
//! no latency and no loss, so what is timed is this library's work and the
//! copy into and out of that network, not a kernel's. Snapshots and messages
//! are made from a fixed seed; the keys a client draws when it joins are
//! random, which changes nothing about the work. Each round repeats the
//! operation until it has taken at least 30 ms; the median and the 95th
//! percentile of the rounds are kept, per operation.

const std = @import("std");
const builtin = @import("builtin");
const session = @import("fluxion_session");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Network = session.transport.Network;

const lib_name = "session";

const protocol: u64 = 0xF1C5_BE7C;
const server_secret: session.crypto.Key = @splat(0x5e);
const ms = std.time.ns_per_ms;

/// One entity of a snapshot as a shooter sends it.
const Entity = struct {
    id: u32,
    x: f32,
    y: f32,
    z: f32,
    yaw: f32,
    pitch: f32,
    health: u8,
    crouched: bool,
    firing: bool,
};

const snapshot_entities = 64;
const tick_clients = 16;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var out_path: ?[]const u8 = null;
    var rounds: usize = 9;
    var only: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const value = if (i + 1 < args.len) args[i + 1] else "";
        if (std.mem.eql(u8, a, "--out")) {
            out_path = value;
            i += 1;
        } else if (std.mem.eql(u8, a, "--only")) {
            only = value;
            i += 1;
        } else if (std.mem.eql(u8, a, "--rounds")) {
            rounds = try std.fmt.parseInt(usize, value, 10);
            i += 1;
        } else if (std.mem.eql(u8, a, "--quick")) {
            rounds = 5;
        } else {
            std.debug.print("unknown argument: {s}\n", .{a});
            return error.BadArgument;
        }
    }

    var stdout_buffer: [4096]u8 = undefined;
    var stdout: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const out = &stdout.interface;
    defer out.flush() catch {};

    var prng = std.Random.DefaultPrng.init(0x5eed_5e55);
    const random = prng.random();

    var entities: [snapshot_entities]Entity = undefined;
    for (&entities, 0..) |*e, k| e.* = .{
        .id = @intCast(k * 7 + 3),
        .x = random.float(f32) * 4096 - 2048,
        .y = random.float(f32) * 256,
        .z = random.float(f32) * 4096 - 2048,
        .yaw = random.float(f32) * std.math.tau,
        .pitch = random.float(f32) - 0.5,
        .health = random.uintLessThan(u8, 101),
        .crouched = random.boolean(),
        .firing = random.uintLessThan(u8, 8) == 0,
    };
    var snapshot_buffer: [session.Connection.max_piece]u8 = undefined;
    const snapshot = try packSnapshot(&snapshot_buffer, &entities);

    var datagram: [session.transport.max_datagram - session.wire.sealed_overhead]u8 = undefined;
    random.bytes(&datagram);
    var small: [64]u8 = undefined;
    random.bytes(&small);
    var key: session.crypto.Key = undefined;
    random.bytes(&key);
    var sealed_datagram: [datagram.len + session.crypto.tag_length]u8 = undefined;
    session.crypto.seal(&sealed_datagram, &datagram, "head", 1, key);
    var sealed_small: [small.len + session.crypto.tag_length]u8 = undefined;
    session.crypto.seal(&sealed_small, &small, "head", 1, key);

    const big_message = try arena.alloc(u8, 64 * 1024);
    random.bytes(big_message);

    var h: Harness = .{ .gpa = gpa, .io = io, .arena = arena, .out = out, .rounds = rounds, .only = only };
    try h.header();

    try h.run("bits-pack-snapshot-64", snapshot.len, snapshot_entities, packOnly, .{&entities});
    try h.run("bits-read-snapshot-64", snapshot.len, snapshot_entities, readSnapshot, .{snapshot});
    try h.run(std.fmt.comptimePrint("seal-{d}", .{datagram.len}), datagram.len, 1, seal, .{ &datagram, key });
    try h.run(std.fmt.comptimePrint("open-{d}", .{datagram.len}), datagram.len, 1, open, .{ &sealed_datagram, key });
    try h.run("seal-64", small.len, 1, seal, .{ &small, key });
    try h.run("open-64", small.len, 1, open, .{ &sealed_small, key });
    try h.run("client-join", 0, 1, join, .{ gpa, io });

    {
        var world: World = undefined;
        try world.init(gpa, io, tick_clients, .{});
        defer world.deinit();
        try h.run(std.fmt.comptimePrint("server-tick-{d}-clients-snapshot", .{tick_clients}), snapshot.len * tick_clients, tick_clients, serverTick, .{ &world, snapshot });
    }
    {
        // A rate that does not hold the message back, so what is timed is
        // the work of cutting it up, sealing, acknowledging and joining it.
        var world: World = undefined;
        try world.init(gpa, io, 1, .{ .rate = 1 << 30 });
        defer world.deinit();
        try h.run("reliable-64k-message-client-to-server", big_message.len, 1, carryReliable, .{ &world, big_message });
    }

    try out.print("\nsnapshot of {d} entities: {d} bytes\n", .{ snapshot_entities, snapshot.len });

    if (out_path) |path| try h.writeJson(path);
}

// -------------------------------------------------------------------------
// Snapshots
// -------------------------------------------------------------------------

fn writeEntity(w: *session.bits.Writer, e: Entity) !void {
    try w.varint(e.id);
    try w.quantized(e.x, -2048, 2048, 1.0 / 32.0);
    try w.quantized(e.y, 0, 256, 1.0 / 32.0);
    try w.quantized(e.z, -2048, 2048, 1.0 / 32.0);
    try w.angle(e.yaw);
    try w.quantized(e.pitch, -0.5, 0.5, 1.0 / 1024.0);
    try w.bits(e.health, 7);
    try w.boolean(e.crouched);
    try w.boolean(e.firing);
}

fn packSnapshot(buffer: []u8, entities: []const Entity) ![]u8 {
    var w: session.bits.Writer = .init(buffer);
    try w.varint(entities.len);
    for (entities) |e| try writeEntity(&w, e);
    return w.written();
}

fn packOnly(entities: []const Entity) !void {
    var buffer: [session.Connection.max_piece]u8 = undefined;
    const bytes = try packSnapshot(&buffer, entities);
    std.mem.doNotOptimizeAway(bytes.ptr);
    std.mem.doNotOptimizeAway(bytes.len);
}

fn readSnapshot(bytes: []const u8) !void {
    var r: session.bits.Reader = .init(bytes);
    const n = try r.varint();
    var sum: f32 = 0;
    for (0..n) |_| {
        const id = try r.varint();
        const x = try r.quantized(-2048, 2048, 1.0 / 32.0);
        const y = try r.quantized(0, 256, 1.0 / 32.0);
        const z = try r.quantized(-2048, 2048, 1.0 / 32.0);
        const yaw = try r.angle();
        const pitch = try r.quantized(-0.5, 0.5, 1.0 / 1024.0);
        const health = try r.bits(7);
        const crouched = try r.boolean();
        const firing = try r.boolean();
        sum += x + y + z + yaw + pitch + @as(f32, @floatFromInt(health + id)) + @as(f32, @floatFromInt(@intFromBool(crouched) + @intFromBool(firing)));
    }
    std.mem.doNotOptimizeAway(sum);
}

// -------------------------------------------------------------------------
// Sealing
// -------------------------------------------------------------------------

fn seal(message: []const u8, key: session.crypto.Key) !void {
    var out: [session.transport.max_datagram]u8 = undefined;
    session.crypto.seal(out[0 .. message.len + session.crypto.tag_length], message, "head", 1, key);
    std.mem.doNotOptimizeAway(&out);
}

fn open(sealed: []const u8, key: session.crypto.Key) !void {
    var out: [session.transport.max_datagram]u8 = undefined;
    const plain = try session.crypto.open(&out, sealed, "head", 1, key);
    std.mem.doNotOptimizeAway(plain.ptr);
}

// -------------------------------------------------------------------------
// Sessions
// -------------------------------------------------------------------------

const max_world_clients = 16;

/// A server and its clients on a network in memory.
const World = struct {
    network: Network,
    server_end: *Network.Endpoint,
    server: session.Server,
    ends: [max_world_clients]*Network.Endpoint,
    clients: [max_world_clients]session.Client,
    count: usize,

    fn init(self: *World, gpa: Allocator, io: Io, count: usize, connection: session.Connection.Config) !void {
        self.count = count;
        self.network = .init(gpa, .{}, 7);
        errdefer self.network.deinit();
        self.server_end = try self.network.endpoint(27015);
        self.server = try .init(gpa, io, self.server_end.transport(), .{
            .protocol = protocol,
            .max_clients = max_world_clients,
            .secret_key = server_secret,
            .connection = connection,
        });
        errdefer self.server.deinit();
        for (self.ends[0..count], self.clients[0..count], 0..) |*end, *client, k| {
            end.* = try self.network.endpoint(@intCast(40000 + k));
            client.* = .init(gpa, end.*.transport(), .{ .protocol = protocol, .connection = connection });
            try client.connect(io, self.network.now, self.server_end.address, "player");
        }
        var joined: usize = 0;
        for (0..200) |_| {
            self.tick(ms);
            while (self.server.next()) |event| switch (event) {
                .connected => joined += 1,
                else => {},
            };
            for (self.clients[0..count]) |*client| while (client.next()) |_| {};
            if (joined == count) return;
        }
        return error.NotJoined;
    }

    fn deinit(self: *World) void {
        for (self.clients[0..self.count]) |*client| client.deinit();
        self.server.deinit();
        self.network.deinit();
    }

    fn tick(self: *World, step: u64) void {
        self.network.now += step;
        self.server.update(self.network.now);
        for (self.clients[0..self.count]) |*client| client.update(self.network.now);
    }
};

/// One client joins a server, from nothing: request, challenge, the key
/// agreement on both ends, accepted.
fn join(gpa: Allocator, io: Io) !void {
    var network: Network = .init(gpa, .{}, 3);
    defer network.deinit();
    const server_end = try network.endpoint(27015);
    const client_end = try network.endpoint(40000);
    var server: session.Server = try .init(gpa, io, server_end.transport(), .{ .protocol = protocol, .secret_key = server_secret });
    defer server.deinit();
    var client: session.Client = .init(gpa, client_end.transport(), .{ .protocol = protocol });
    defer client.deinit();
    try client.connect(io, network.now, server_end.address, "player");
    for (0..50) |_| {
        network.now += ms;
        client.update(network.now);
        server.update(network.now);
        while (server.next()) |_| {}
        while (client.next()) |event| switch (event) {
            .connected => return,
            .disconnected => return error.Refused,
            else => {},
        };
    }
    return error.NotJoined;
}

/// A server's frame: a snapshot to every client, every client's input in,
/// and both ends updated.
fn serverTick(world: *World, snapshot: []const u8) !void {
    world.server.broadcast(.sequenced, snapshot);
    for (world.clients[0..world.count]) |*client| try client.send(.unreliable, snapshot[0..40]);
    world.tick(16 * ms);
    var got: usize = 0;
    while (world.server.next()) |event| switch (event) {
        .message => got += 1,
        .disconnected => return error.Dropped,
        else => {},
    };
    for (world.clients[0..world.count]) |*client| while (client.next()) |event| switch (event) {
        .message => |m| got += m.data.len,
        .disconnected => return error.Dropped,
        else => {},
    };
    std.mem.doNotOptimizeAway(got);
}

/// A 64 KiB reliable message from client to server, sent until it has
/// arrived whole.
fn carryReliable(world: *World, message: []const u8) !void {
    try world.clients[0].send(.reliable, message);
    for (0..1000) |_| {
        world.tick(ms);
        while (world.clients[0].next()) |_| {}
        while (world.server.next()) |event| switch (event) {
            .message => |m| if (m.data.len == message.len) {
                std.mem.doNotOptimizeAway(m.data.ptr);
                // Let the acknowledgements back before the next one.
                world.tick(ms);
                while (world.clients[0].next()) |_| {}
                return;
            },
            .disconnected => return error.Dropped,
            else => {},
        };
    }
    return error.NotArrived;
}

// -------------------------------------------------------------------------
// Timing, and fluxion-bench-v1
// -------------------------------------------------------------------------

fn millis(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_ms;
}

/// A duration in the unit that suits it, twelve columns wide.
const Duration = struct {
    ns: u64,

    pub fn format(d: Duration, w: *Io.Writer) Io.Writer.Error!void {
        const ns: f64 = @floatFromInt(d.ns);
        if (d.ns < 10_000) {
            try w.print("{d:>9} ns", .{d.ns});
        } else if (d.ns < 10 * std.time.ns_per_ms) {
            try w.print("{d:>9.2} us", .{ns / std.time.ns_per_us});
        } else {
            try w.print("{d:>9.2} ms", .{ns / std.time.ns_per_ms});
        }
    }
};

fn ratio(a: u64, b: u64) f64 {
    return @as(f64, @floatFromInt(a)) / @as(f64, @floatFromInt(@max(b, 1)));
}

const Extra = struct { key: []const u8, value: f64 };

const Result = struct {
    name: []const u8,
    ns_median: u64,
    ns_p95: u64,
    iters: u64,
    /// Bytes read or written per operation, for MB/s; 0 where that means nothing.
    bytes: u64,
    /// Things handled per operation (records, keys, files), for a rate of those.
    items: u64,
    extras: [4]Extra = undefined,
    extra_count: usize = 0,

    fn addExtra(r: *Result, key: []const u8, value: f64) void {
        r.extras[r.extra_count] = .{ .key = key, .value = value };
        r.extra_count += 1;
    }

    fn spreadPercent(r: Result) f64 {
        return 100 * @as(f64, @floatFromInt(r.ns_p95 - r.ns_median)) / @as(f64, @floatFromInt(@max(r.ns_median, 1)));
    }

    fn mbPerSecond(r: Result) f64 {
        return @as(f64, @floatFromInt(r.bytes)) / (1024 * 1024) / (@as(f64, @floatFromInt(@max(r.ns_median, 1))) / std.time.ns_per_s);
    }

    fn perSecond(r: Result, count: u64) f64 {
        return @as(f64, @floatFromInt(count)) / (@as(f64, @floatFromInt(@max(r.ns_median, 1))) / std.time.ns_per_s);
    }
};

const Harness = struct {
    gpa: Allocator,
    io: Io,
    arena: Allocator,
    out: *Io.Writer,
    rounds: usize,
    only: ?[]const u8,
    results: std.ArrayList(Result) = .empty,

    const min_round_ns = 30 * std.time.ns_per_ms;
    const max_rounds = 64;

    fn header(h: *Harness) !void {
        try h.out.print("{s:<40}{s:>12}{s:>12}{s:>10}{s:>8}\n", .{ "case", "median", "p95", "MB/s", "spread" });
        try h.out.flush();
    }

    fn find(h: *Harness, name: []const u8) ?Result {
        for (h.results.items) |r| if (std.mem.eql(u8, r.name, name)) return r;
        return null;
    }

    /// Times `f(args...)`, which is one operation. Each round repeats it
    /// until the round has taken at least 30 ms.
    fn run(h: *Harness, name: []const u8, bytes: u64, items: u64, comptime f: anytype, args: anytype) !void {
        if (h.only) |o| if (std.mem.indexOf(u8, name, o) == null) return;
        const rounds = @min(h.rounds, max_rounds);

        // Warm up, then find how many operations fill a round.
        try @call(.auto, f, args);
        var reps: u64 = 1;
        while (true) {
            const t = Io.Timestamp.now(h.io, .awake);
            for (0..reps) |_| try @call(.auto, f, args);
            const took = nanosSince(h.io, t);
            if (took >= min_round_ns) break;
            reps = if (took == 0) reps * 16 else @max(reps + 1, reps * min_round_ns / took + reps / 8);
        }

        var samples: [max_rounds]u64 = undefined;
        for (samples[0..rounds]) |*s| {
            const t = Io.Timestamp.now(h.io, .awake);
            for (0..reps) |_| try @call(.auto, f, args);
            s.* = nanosSince(h.io, t) / reps;
        }
        const sorted = samples[0..rounds];
        std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
        const p95_index = @min(sorted.len - 1, (sorted.len * 95 + 99) / 100 - 1);
        const r: Result = .{
            .name = name,
            .ns_median = sorted[sorted.len / 2],
            .ns_p95 = sorted[p95_index],
            .iters = reps * rounds,
            .bytes = bytes,
            .items = items,
        };
        try h.results.append(h.arena, r);
        try h.out.print("{s:<40}{f}{f}{d:>10.1}{d:>7.1}%\n", .{ name, Duration{ .ns = r.ns_median }, Duration{ .ns = r.ns_p95 }, r.mbPerSecond(), r.spreadPercent() });
        try h.out.flush();
    }

    fn writeJson(h: *Harness, path: []const u8) !void {
        var j: Io.Writer.Allocating = .init(h.gpa);
        defer j.deinit();
        const w = &j.writer;
        try w.print("{{\"schema\": \"fluxion-bench-v1\", \"lib\": \"{s}\", \"machine\": {{\"cpu\": \"{s}\", \"arch\": \"{s}\", \"os\": \"{s}\"}}, \"optimize\": \"{s}\", \"rounds\": {d},\n \"results\": [\n", .{
            lib_name, builtin.cpu.model.name, @tagName(builtin.cpu.arch), @tagName(builtin.os.tag), @tagName(builtin.mode), @min(h.rounds, max_rounds),
        });
        for (h.results.items, 0..) |r, k| {
            try w.print("  {{\"lib\": \"{s}\", \"case\": \"{s}\", \"better\": \"lower\", \"ns_median\": {d}, \"ns_p95\": {d}, \"bytes\": {d}, \"iters\": {d}, \"extra\": {{\"spread_pct\": {d:.2}, \"ops_s\": {d:.2}", .{
                lib_name, r.name, r.ns_median, r.ns_p95, r.bytes, r.iters, r.spreadPercent(), r.perSecond(1),
            });
            if (r.bytes > 0) try w.print(", \"mb_s\": {d:.2}", .{r.mbPerSecond()});
            if (r.items > 0) try w.print(", \"items\": {d}, \"items_s\": {d:.2}", .{ r.items, r.perSecond(r.items) });
            for (r.extras[0..r.extra_count]) |e| try w.print(", \"{s}\": {d:.3}", .{ e.key, e.value });
            try w.print("}}}}{s}\n", .{if (k + 1 < h.results.items.len) "," else ""});
        }
        try w.writeAll(" ]}\n");
        try Io.Dir.cwd().writeFile(h.io, .{ .sub_path = path, .data = j.written() });
        try h.out.print("wrote {s}\n", .{path});
    }
};

fn nanosSince(io: Io, start: Io.Timestamp) u64 {
    const elapsed = start.durationTo(Io.Timestamp.now(io, .awake));
    return @intCast(elapsed.nanoseconds);
}
