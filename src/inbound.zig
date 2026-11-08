//! Client local inbound: SOCKS5 (CONNECT + UDP ASSOCIATE), SOCKS4/4a (CONNECT)
//! and HTTP proxy (CONNECT + plain absolute-URI requests), auto-detected from
//! the first byte like cmd/client/inbound.go.
const std = @import("std");
const rt = @import("rt.zig");
const log = @import("log.zig");
const session = @import("session.zig");
const socksaddr = @import("socksaddr.zig");
const conn = @import("conn.zig");
const relay = @import("relay.zig");
const uot = @import("uot.zig");
const Addr = socksaddr.Addr;
const TcpConn = conn.TcpConn;
const Stream = session.Stream;
const net = std.Io.net;

pub const Inbound = struct {
    client: *session.Client,
    /// IP the SOCKS5 UDP relay socket binds to / reports.
    udp_bind_ip: net.IpAddress,
};

pub var inbound: Inbound = undefined;

/// CreateProxy: open a stream and send the destination SocksAddr.
pub fn createProxy(dest: *const Addr) !*Stream {
    const st = try inbound.client.createStream();
    var buf: [300]u8 = undefined;
    const n = dest.encode(.socks, &buf);
    st.writeAll(buf[0..n]) catch |e| {
        st.deinit();
        return e;
    };
    return st;
}

pub fn handleConnection(stream: net.Stream) void {
    var tcp = TcpConn.init(stream);
    defer tcp.close();
    const first = tcp.peekByte() catch return;
    switch (first) {
        5 => socks5(&tcp) catch |e| log.debug("socks5: {t}", .{e}),
        4 => socks4(&tcp) catch |e| log.debug("socks4: {t}", .{e}),
        else => http(&tcp) catch |e| log.debug("http: {t}", .{e}),
    }
}

fn proxyTcp(tcp: *TcpConn, st: *Stream) void {
    defer st.deinit();
    relay.relay(tcp, st);
}

// ---------------------------------------------------------------- SOCKS5

fn socks5Reply(tcp: *TcpConn, rep: u8, bind: ?*const Addr) !void {
    var buf: [300]u8 = undefined;
    buf[0] = 5;
    buf[1] = rep;
    buf[2] = 0;
    const zero: Addr = .{ .kind = .ipv4 };
    const a = bind orelse &zero;
    const n = a.encode(.socks, buf[3..]);
    try tcp.writeAll(buf[0 .. 3 + n]);
}

fn socks5(tcp: *TcpConn) !void {
    var h: [2]u8 = undefined;
    try tcp.readFull(&h);
    var methods: [255]u8 = undefined;
    try tcp.readFull(methods[0..h[1]]);
    if (std.mem.indexOfScalar(u8, methods[0..h[1]], 0) == null) {
        try tcp.writeAll(&.{ 5, 0xff });
        return error.NoAcceptableAuthMethod;
    }
    try tcp.writeAll(&.{ 5, 0 });

    var req: [3]u8 = undefined;
    try tcp.readFull(&req);
    if (req[0] != 5) return error.BadVersion;
    const dest = Addr.decode(tcp, .socks) catch |e| {
        socks5Reply(tcp, 8, null) catch {};
        return e;
    };
    switch (req[1]) {
        1 => { // CONNECT
            const st = createProxy(&dest) catch |e| {
                log.err("CreateProxy: {t}", .{e});
                socks5Reply(tcp, 1, null) catch {};
                return;
            };
            socks5Reply(tcp, 0, null) catch {
                st.deinit();
                return;
            };
            log.debug("socks5 connect {f}", .{&dest});
            proxyTcp(tcp, st);
        },
        3 => try udpAssociate(tcp, &dest),
        else => try socks5Reply(tcp, 7, null),
    }
}

// ---------------------------------------------------------------- SOCKS4/4a

fn socks4(tcp: *TcpConn) !void {
    var h: [8]u8 = undefined;
    try tcp.readFull(&h);
    if (h[1] != 1) {
        try tcp.writeAll(&.{ 0, 0x5b, 0, 0, 0, 0, 0, 0 });
        return error.UnsupportedCommand;
    }
    const port = std.mem.readInt(u16, h[2..4], .big);
    var line: [256]u8 = undefined;
    _ = try readCString(tcp, &line); // user id
    var dest: Addr = .{ .kind = .ipv4, .ip4 = h[4..8].*, .port = port };
    if (h[4] == 0 and h[5] == 0 and h[6] == 0 and h[7] != 0) { // 4a
        const host = try readCString(tcp, &line);
        dest = try Addr.fromFqdn(host, port);
    }
    const st = createProxy(&dest) catch |e| {
        log.err("CreateProxy: {t}", .{e});
        tcp.writeAll(&.{ 0, 0x5b, 0, 0, 0, 0, 0, 0 }) catch {};
        return;
    };
    tcp.writeAll(&.{ 0, 0x5a, 0, 0, 0, 0, 0, 0 }) catch {
        st.deinit();
        return;
    };
    proxyTcp(tcp, st);
}

fn readCString(tcp: *TcpConn, out: []u8) ![]u8 {
    var n: usize = 0;
    while (true) {
        const c = try tcp.readByte();
        if (c == 0) return out[0..n];
        if (n >= out.len) return error.TooLong;
        out[n] = c;
        n += 1;
    }
}

// ---------------------------------------------------------------- HTTP

fn http(tcp: *TcpConn) !void {
    var line_buf: [8192]u8 = undefined;
    const line = try tcp.readLine(&line_buf);
    var parts = std.mem.tokenizeScalar(u8, line, ' ');
    const method = parts.next() orelse return error.BadRequest;
    const target = parts.next() orelse return error.BadRequest;
    const version = parts.next() orelse "HTTP/1.1";

    var headers: std.ArrayList(u8) = .empty;
    defer headers.deinit(rt.gpa);
    var hl_buf: [8192]u8 = undefined;
    while (true) {
        const hl = try tcp.readLine(&hl_buf);
        if (hl.len == 0) break;
        if (headers.items.len > 64 * 1024) return error.HeadersTooLarge;
        if (std.ascii.startsWithIgnoreCase(hl, "proxy-connection:") or
            std.ascii.startsWithIgnoreCase(hl, "proxy-authorization:")) continue;
        try headers.appendSlice(rt.gpa, hl);
        try headers.appendSlice(rt.gpa, "\r\n");
    }

    if (std.ascii.eqlIgnoreCase(method, "CONNECT")) {
        const hp = socksaddr.splitHostPort(target) catch {
            try tcp.writeAll("HTTP/1.1 400 Bad Request\r\n\r\n");
            return;
        };
        const dest = try Addr.fromFqdn(hp.host, hp.port);
        const st = createProxy(&dest) catch |e| {
            log.err("CreateProxy: {t}", .{e});
            tcp.writeAll("HTTP/1.1 502 Bad Gateway\r\n\r\n") catch {};
            return;
        };
        tcp.writeAll("HTTP/1.1 200 Connection established\r\n\r\n") catch {
            st.deinit();
            return;
        };
        proxyTcp(tcp, st);
        return;
    }

    // Plain proxy request: absolute URI http://host[:port]/path
    const prefix = "http://";
    if (!std.ascii.startsWithIgnoreCase(target, prefix)) {
        try tcp.writeAll("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    }
    const rest = target[prefix.len..];
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    const authority = rest[0..slash];
    const path = if (slash < rest.len) rest[slash..] else "/";
    var host = authority;
    if (std.mem.lastIndexOfScalar(u8, host, '@')) |at| host = host[at + 1 ..];
    var port: u16 = 80;
    if (socksaddr.splitHostPort(host)) |hp| {
        host = hp.host;
        port = hp.port;
    } else |_| {
        if (host.len >= 2 and host[0] == '[') host = host[1 .. host.len - 1];
    }
    const dest = Addr.fromFqdn(host, port) catch {
        try tcp.writeAll("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    };
    const st = createProxy(&dest) catch |e| {
        log.err("CreateProxy: {t}", .{e});
        tcp.writeAll("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n") catch {};
        return;
    };
    var head: std.ArrayList(u8) = .empty;
    defer head.deinit(rt.gpa);
    try head.print(rt.gpa, "{s} {s} {s}\r\n", .{ method, path, version });
    try head.appendSlice(rt.gpa, headers.items);
    try head.appendSlice(rt.gpa, "\r\n");
    st.writeAll(head.items) catch {
        st.deinit();
        return;
    };
    proxyTcp(tcp, st);
}

// ---------------------------------------------------------------- SOCKS5 UDP

const UdpCtx = struct {
    tcp: *TcpConn,
    st: *Stream,
    udp: *uot.UdpSock,
    request_dest: Addr,
    client_addr: ?net.IpAddress = null,
    mutex: std.Io.Mutex = .init,
    stop: std.atomic.Value(bool) = .init(false),
    sent_request: bool = false,

    fn getClient(c: *UdpCtx) ?net.IpAddress {
        c.mutex.lockUncancelable(rt.io);
        defer c.mutex.unlock(rt.io);
        return c.client_addr;
    }
};

fn udpLocalToStream(c: *UdpCtx) void {
    var buf: [65535]u8 = undefined;
    var out: [65535 + 600]u8 = undefined;
    while (!c.stop.load(.acquire)) {
        const msg = c.udp.sock.receiveTimeout(rt.io, &buf, .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } }) catch |e| switch (e) {
            error.Timeout => continue,
            else => break,
        };
        const d = msg.data;
        if (d.len < 4 or d[2] != 0) continue; // fragmentation not supported
        var r: SliceReader = .{ .s = d[3..] };
        const dest = Addr.decode(&r, .socks) catch continue;
        const payload = d[3 + r.pos ..];
        {
            c.mutex.lockUncancelable(rt.io);
            c.client_addr = msg.from;
            c.mutex.unlock(rt.io);
        }
        var n: usize = 0;
        if (!c.sent_request) { // uot.LazyConn: request goes with the first packet
            out[0] = 0; // isConnect = false
            n = 1 + c.request_dest.encode(.socks, out[1..]);
            c.sent_request = true;
        }
        n += dest.encode(.uot, out[n..]);
        std.mem.writeInt(u16, out[n..][0..2], @intCast(payload.len), .big);
        n += 2;
        @memcpy(out[n..][0..payload.len], payload);
        n += payload.len;
        c.st.writeAll(out[0..n]) catch break;
    }
    c.stop.store(true, .release);
    c.tcp.abort();
}

fn udpStreamToLocal(c: *UdpCtx) void {
    var out: [65535 + 300]u8 = undefined;
    while (!c.stop.load(.acquire)) {
        const src = Addr.decode(c.st, .uot) catch break;
        var lb: [2]u8 = undefined;
        c.st.readFull(&lb) catch break;
        const len = std.mem.readInt(u16, &lb, .big);
        out[0] = 0;
        out[1] = 0;
        out[2] = 0;
        const hl = 3 + src.encode(.socks, out[3..]);
        c.st.readFull(out[hl..][0..len]) catch break;
        if (c.getClient()) |dst| c.udp.sendTo(dst, out[0 .. hl + len]) catch {};
    }
    c.stop.store(true, .release);
    c.tcp.abort();
}

fn udpAssociate(tcp: *TcpConn, dest: *const Addr) !void {
    var udp: uot.UdpSock = blk: {
        const s = inbound.udp_bind_ip.bind(rt.io, .{ .mode = .dgram }) catch |e| {
            socks5Reply(tcp, 1, null) catch {};
            return e;
        };
        break :blk .{ .sock = s, .dual = false };
    };
    defer udp.close();
    var bound = Addr.fromIpAddress(udp.sock.address);
    if (bound.kind == .ipv4 and std.mem.eql(u8, &bound.ip4, &.{ 0, 0, 0, 0 })) bound.ip4 = .{ 127, 0, 0, 1 };

    const magic = try Addr.fromFqdn(uot.magic_address, 0);
    const st = createProxy(&magic) catch |e| {
        log.err("CreateProxy: {t}", .{e});
        socks5Reply(tcp, 1, null) catch {};
        return;
    };
    defer st.deinit();
    try socks5Reply(tcp, 0, &bound);
    log.debug("socks5 udp associate, relay at {f}", .{&bound});

    var ctx: UdpCtx = .{ .tcp = tcp, .st = st, .udp = &udp, .request_dest = dest.* };
    const t1 = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, udpLocalToStream, .{&ctx});
    const t2 = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, udpStreamToLocal, .{&ctx}) catch |e| {
        ctx.stop.store(true, .release);
        t1.join();
        return e;
    };
    // The association lives as long as the TCP control connection.
    var discard: [512]u8 = undefined;
    while (true) {
        const n = tcp.read(&discard) catch 0;
        if (n == 0) break;
    }
    ctx.stop.store(true, .release);
    st.close();
    t1.join();
    t2.join();
}

const SliceReader = struct {
    s: []const u8,
    pos: usize = 0,
    pub fn readFull(self: *SliceReader, buf: []u8) !void {
        if (self.s.len - self.pos < buf.len) return error.EndOfStream;
        @memcpy(buf, self.s[self.pos..][0..buf.len]);
        self.pos += buf.len;
    }
};
