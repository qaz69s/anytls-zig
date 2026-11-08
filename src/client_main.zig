//! anytls-client (cmd/client): local SOCKS5/SOCKS4/HTTP proxy -> anytls server.
const std = @import("std");
const anytls = @import("anytls");
const rt = anytls.rt;
const log = anytls.log;
const padding = anytls.padding;
const flags = anytls.flags;
const session = anytls.session;
const socksaddr = anytls.socksaddr;
const conn = anytls.conn;
const net = std.Io.net;

var password_sha256: [32]u8 = undefined;

const DialCtx = struct {
    host: []const u8,
    port: u16,
    sni: []const u8, // "" => no SNI
};
var dial_ctx: DialCtx = undefined;

pub fn main(init: std.process.Init) !void {
    rt.init(init.io, std.heap.smp_allocator);
    log.setFromEnv(init.environ_map.get("LOG_LEVEL"));
    log.setTimezoneFromEnv(init.environ_map.get("LOG_TZ_OFFSET"));
    try padding.initDefault(rt.gpa);
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);
    var specs = [_]flags.Spec{
        .{ .name = "l", .kind = .string, .usage = "socks5 listen port", .default = "127.0.0.1:1080" },
        .{ .name = "s", .kind = .string, .usage = "Server address or anytls:// link", .default = "" },
        .{ .name = "sni", .kind = .string, .usage = "Server Name Indication", .default = "" },
        .{ .name = "p", .kind = .string, .usage = "Password", .default = "" },
        .{ .name = "m", .kind = .int, .usage = "Reserved min idle session", .default = "5" },
        .{ .name = "dr", .kind = .boolean, .usage = "Disable client session reuse", .default = "false" },
    };
    flags.parse(args[0], args[1..], &specs);
    const listen = flags.find(&specs, "l").str();
    var server_addr: []const u8 = flags.find(&specs, "s").str();
    var sni: []const u8 = flags.find(&specs, "sni").str();
    var password: []const u8 = flags.find(&specs, "p").str();
    const min_idle = flags.find(&specs, "m").int() catch 5;
    const disable_reuse = flags.find(&specs, "dr").boolean();

    if (std.mem.startsWith(u8, server_addr, "anytls://")) {
        const u = parseAnytlsUri(arena, server_addr) catch |e| log.fatal("error server address: {s} {t}", .{ server_addr, e });
        server_addr = u.host_port;
        if (u.password) |p| password = p;
        sni = u.sni;
    }

    if (server_addr.len == 0) log.fatal("please set -s server adreess", .{});
    if (password.len == 0) log.fatal("please set -p password", .{});
    const hp = socksaddr.splitHostPort(server_addr) catch |e| log.fatal("error server address: {s} {t}", .{ server_addr, e });

    std.crypto.hash.sha2.Sha256.hash(password, &password_sha256, .{});

    // Go: ServerName defaults to "127.0.0.1" which (being an IP) disables SNI.
    const sni_host: []const u8 = if (sni.len == 0 or socksaddr.Addr.fromIpText(sni, 0) != null) "" else sni;
    dial_ctx = .{ .host = hp.host, .port = hp.port, .sni = sni_host };

    log.info("[Client] {s}", .{session.program_version_name});
    log.info("[Client] socks5/http {s} => {s}", .{ listen, server_addr });

    const lhp = socksaddr.splitHostPort(listen) catch |e| log.fatal("listen socks5 tcp: {s}: {t}", .{ listen, e });
    const laddr = net.IpAddress.parse(if (lhp.host.len == 0) "0.0.0.0" else lhp.host, lhp.port) catch |e|
        log.fatal("listen socks5 tcp: {s}: {t}", .{ listen, e });
    var server = laddr.listen(rt.io, .{ .mode = .stream, .reuse_address = true }) catch |e|
        log.fatal("listen socks5 tcp: {t}", .{e});

    const client = try session.Client.create(dial, &dial_ctx, 30_000, 30_000, @intCast(@max(0, min_idle)), disable_reuse);
    client.debug_pool = if (init.environ_map.get("CLIENT_DEBUG_SESSION_POOL")) |v| std.mem.eql(u8, v, "1") else false;
    if (init.environ_map.get("CLIENT_DEBUG_PADDING_SCHEME")) |v| {
        if (std.mem.eql(u8, v, "1")) session.ignore_padding_updates = true;
    }
    var udp_ip = laddr;
    udp_ip.setPort(0);
    anytls.inbound.inbound = .{ .client = client, .udp_bind_ip = udp_ip };

    while (true) {
        const stream = server.accept(rt.io) catch |e| {
            log.err("accept: {t}", .{e});
            rt.sleepMs(100);
            continue;
        };
        rt.spawn(anytls.inbound.handleConnection, .{stream}) catch |e| {
            log.err("spawn: {t}", .{e});
            stream.close(rt.io);
        };
    }
}

/// createOutboundConnection: TCP + TLS (no verification) + auth header.
fn dial(ctx_ptr: *anyopaque) anyerror!*conn.TlsConn {
    const ctx: *DialCtx = @ptrCast(@alignCast(ctx_ptr));
    const stream = try conn.dialHost(ctx.host, ctx.port);
    const tc = conn.TlsConn.client(stream, ctx.sni) catch |e| {
        stream.close(rt.io);
        return e;
    };
    errdefer {
        tc.shutdown();
        tc.destroy();
    }
    var sizes: [padding.max_sizes]i32 = undefined;
    const pad = padding.load().generate(0, &sizes);
    const pad_len: usize = if (pad.len > 0 and pad[0] > 0) @intCast(@min(pad[0], 65535)) else 0;
    var buf: [34 + 65535]u8 = undefined;
    @memcpy(buf[0..32], &password_sha256);
    std.mem.writeInt(u16, buf[32..34], @intCast(pad_len), .big);
    @memset(buf[34..][0..pad_len], 0);
    try tc.writeAll(buf[0 .. 34 + pad_len]);
    return tc;
}

const Uri = struct {
    host_port: []const u8,
    password: ?[]const u8,
    sni: []const u8,
};

/// anytls://[auth@]hostname[:port]/?sni=...&insecure=1#name (docs/uri_scheme.md)
fn parseAnytlsUri(arena: std.mem.Allocator, s: []const u8) !Uri {
    var rest = s["anytls://".len..];
    if (std.mem.indexOfScalar(u8, rest, '#')) |i| rest = rest[0..i];
    var query: []const u8 = "";
    if (std.mem.indexOfScalar(u8, rest, '?')) |i| {
        query = rest[i + 1 ..];
        rest = rest[0..i];
    }
    if (std.mem.indexOfScalar(u8, rest, '/')) |i| rest = rest[0..i];
    var password: ?[]const u8 = null;
    if (std.mem.lastIndexOfScalar(u8, rest, '@')) |i| {
        password = try percentDecode(arena, rest[0..i]);
        rest = rest[i + 1 ..];
    }
    // default port 443 (uri_scheme.md)
    const has_port = blk: {
        if (rest.len > 0 and rest[0] == '[') break :blk std.mem.indexOf(u8, rest, "]:") != null;
        break :blk std.mem.indexOfScalar(u8, rest, ':') != null;
    };
    const host_port = if (has_port) rest else try std.fmt.allocPrint(arena, "{s}:443", .{rest});
    var sni: []const u8 = "";
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
        if (std.mem.eql(u8, kv[0..eq], "sni")) sni = try percentDecode(arena, kv[eq + 1 ..]);
    }
    return .{ .host_port = host_port, .password = password, .sni = sni };
}

fn percentDecode(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out = try arena.alloc(u8, s.len);
    var i: usize = 0;
    var n: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '%' and i + 2 < s.len) {
            out[n] = std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch return error.InvalidPercentEncoding;
            i += 2;
        } else out[n] = s[i];
        n += 1;
    }
    return out[0..n];
}
