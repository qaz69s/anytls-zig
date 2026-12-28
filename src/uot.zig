//! sing udp-over-tcp v2 (common/uot). Destination "sp.v2.udp-over-tcp.arpa".
//!   request : isConnect(u8) + Socksaddr(socks family)
//!   packet  : [uot Socksaddr if !isConnect] + len(u16 BE) + payload
const std = @import("std");
const rt = @import("rt.zig");
const log = @import("log.zig");
const socksaddr = @import("socksaddr.zig");
const Stream = @import("session.zig").Stream;
const net = std.Io.net;
const Addr = socksaddr.Addr;

pub const magic_address = "sp.v2.udp-over-tcp.arpa";
pub const legacy_magic_address = "sp.udp-over-tcp.arpa";

pub fn isUotDestination(a: *const Addr) bool {
    return a.kind == .fqdn and std.mem.indexOf(u8, a.fqdn(), "udp-over-tcp.arpa") != null;
}

/// Resolve an Addr to an IP (DNS for FQDN). Returns null on failure.
pub fn resolve(a: *const Addr) ?net.IpAddress {
    if (a.kind != .fqdn) return a.toIpAddress();
    const hn = net.HostName.init(a.fqdn()) catch return null;
    var buf: [16]net.HostName.LookupResult = undefined;
    var q: std.Io.Queue(net.HostName.LookupResult) = .init(&buf);
    hn.lookup(rt.io, &q, .{ .port = a.port }) catch return null;
    var first: ?net.IpAddress = null;
    while (q.getOneUncancelable(rt.io)) |r| switch (r) {
        .address => |ip| {
            if (first == null) first = ip;
        },
        else => {},
    } else |_| {}
    return first;
}

/// Convert to an address usable on a dual-stack [::] socket.
fn toDualStack(ip: net.IpAddress, dual: bool) net.IpAddress {
    if (!dual) return ip;
    return switch (ip) {
        .ip4 => |v| .{ .ip6 = net.Ip6Address.fromIp4(v) },
        .ip6 => ip,
    };
}

pub const UdpSock = struct {
    sock: net.Socket,
    dual: bool,

    pub fn open() !UdpSock {
        const any6: net.IpAddress = .{ .ip6 = net.Ip6Address.unspecified(0) };
        if (any6.bind(rt.io, .{ .mode = .dgram, .ip6_only = false })) |s| {
            return .{ .sock = s, .dual = true };
        } else |_| {}
        const any4: net.IpAddress = .{ .ip4 = net.Ip4Address.unspecified(0) };
        return .{ .sock = try any4.bind(rt.io, .{ .mode = .dgram }), .dual = false };
    }

    pub fn sendTo(u: *UdpSock, dest: net.IpAddress, data: []const u8) !void {
        const d = toDualStack(dest, u.dual);
        try u.sock.send(rt.io, &d, data);
    }

    pub fn close(u: *UdpSock) void {
        u.sock.close(rt.io);
    }
};

const ServerCtx = struct {
    stream: *Stream,
    udp: *UdpSock,
    is_connect: bool,
    destination: Addr,
    stop: std.atomic.Value(bool) = .init(false),
    /// Monotonic ms of the last packet in either direction.
    last_active_ms: std.atomic.Value(i64),
};

/// Close a UDP association after this long with no packet either way (like
/// sing-box's UDP NAT timeout). Without it every DNS / QUIC flow the client
/// never closes keeps two threads, a socket and a 256 KiB pipe forever.
pub const idle_timeout_ms: i64 = 120_000;

fn udpToStream(ctx: *ServerCtx) void {
    var buf: [65535 + 300]u8 = undefined;
    const hdr_room = 300;
    while (!ctx.stop.load(.acquire)) {
        const msg = ctx.udp.sock.receiveTimeout(rt.io, buf[hdr_room..], .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } }) catch |e| switch (e) {
            error.Timeout => {
                if (rt.nowMs() - ctx.last_active_ms.load(.monotonic) > idle_timeout_ms) break;
                continue;
            },
            else => break,
        };
        ctx.last_active_ms.store(rt.nowMs(), .monotonic);
        const n = msg.data.len;
        var hdr: [300]u8 = undefined;
        var hl: usize = 0;
        if (!ctx.is_connect) {
            const src = Addr.fromIpAddress(msg.from);
            hl = src.encode(.uot, &hdr);
        }
        std.mem.writeInt(u16, hdr[hl..][0..2], @intCast(n), .big);
        hl += 2;
        const start = hdr_room - hl;
        @memcpy(buf[start..hdr_room], hdr[0..hl]);
        ctx.stream.writeAll(buf[start .. hdr_room + n]) catch break;
    }
    ctx.stop.store(true, .release);
    ctx.stream.close();
}

/// Server side: handle a stream whose destination is the UoT magic address.
pub fn serve(st: *Stream) void {
    var flag: [1]u8 = undefined;
    st.readFull(&flag) catch return;
    const dest = Addr.decode(st, .socks) catch |e| {
        log.debug("uot read request: {t}", .{e});
        return;
    };
    var udp = UdpSock.open() catch |e| {
        st.handshakeFailure(@errorName(e));
        return;
    };
    defer udp.close();
    st.handshakeSuccess();

    var ctx: ServerCtx = .{ .stream = st, .udp = &udp, .is_connect = flag[0] != 0, .destination = dest, .last_active_ms = .init(rt.nowMs()) };
    const t = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, udpToStream, .{&ctx}) catch return;
    defer {
        ctx.stop.store(true, .release);
        st.close();
        t.join();
    }

    var cached_name: ?Addr = null;
    var cached_ip: ?net.IpAddress = null;
    var buf: [65535]u8 = undefined;
    while (!ctx.stop.load(.acquire)) {
        const target = if (ctx.is_connect) dest else (Addr.decode(st, .uot) catch break);
        var lb: [2]u8 = undefined;
        st.readFull(&lb) catch break;
        const len = std.mem.readInt(u16, &lb, .big);
        st.readFull(buf[0..len]) catch break;
        ctx.last_active_ms.store(rt.nowMs(), .monotonic);
        var ip: ?net.IpAddress = null;
        if (target.kind == .fqdn) {
            if (cached_name) |cn| {
                if (cn.port == target.port and std.mem.eql(u8, cn.fqdn(), target.fqdn())) ip = cached_ip;
            }
            if (ip == null) {
                ip = resolve(&target);
                cached_name = target;
                cached_ip = ip;
            }
        } else ip = target.toIpAddress();
        if (ip) |dst| udp.sendTo(dst, buf[0..len]) catch |e| log.debug("uot send: {t}", .{e});
    }
}
