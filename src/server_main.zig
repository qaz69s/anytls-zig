//! anytls-server (cmd/server)
const std = @import("std");
const tls = @import("tls");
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
var cert_key: tls.config.CertKeyPair = undefined;

pub fn main(init: std.process.Init) !void {
    rt.init(init.io, std.heap.smp_allocator);
    log.setFromEnv(init.environ_map.get("LOG_LEVEL"));
    log.setTimezoneFromEnv(init.environ_map.get("LOG_TZ_OFFSET"));
    try padding.initDefault(rt.gpa);

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var specs = [_]flags.Spec{
        .{ .name = "l", .kind = .string, .usage = "server listen port", .default = "0.0.0.0:8443" },
        .{ .name = "p", .kind = .string, .usage = "password", .default = "" },
        .{ .name = "padding-scheme", .kind = .string, .usage = "padding-scheme", .default = "" },
        .{ .name = "cert", .kind = .string, .usage = "TLS certificate PEM file (optional, default: self-signed ECDSA)", .default = "" },
        .{ .name = "key", .kind = .string, .usage = "TLS private key PEM file (optional, used with -cert)", .default = "" },
    };
    flags.parse(args[0], args[1..], &specs);
    const listen = flags.find(&specs, "l").str();
    const password = flags.find(&specs, "p").str();
    const scheme_path = flags.find(&specs, "padding-scheme").str();
    const cert_path = flags.find(&specs, "cert").str();
    const key_path = flags.find(&specs, "key").str();

    if (password.len == 0) log.fatal("please set password", .{});
    if (scheme_path.len > 0) {
        const b = std.Io.Dir.cwd().readFileAlloc(rt.io, scheme_path, rt.gpa, .limited(1 << 20)) catch |e|
            log.fatal("open {s}: {t}", .{ scheme_path, e });
        if (padding.update(rt.gpa, b)) {
            log.info("loaded padding scheme file: {s}", .{scheme_path});
        } else {
            log.err("wrong format padding scheme file: {s}", .{scheme_path});
        }
        rt.gpa.free(b);
    }

    std.crypto.hash.sha2.Sha256.hash(password, &password_sha256, .{});

    log.info("[Server] {s}", .{session.program_version_name});
    log.info("[Server] Listening TCP {s}", .{listen});

    const hp = socksaddr.splitHostPort(listen) catch |e| log.fatal("listen server tcp: {s}: {t}", .{ listen, e });
    const host = if (hp.host.len == 0) "0.0.0.0" else hp.host;
    const addr = net.IpAddress.parse(host, hp.port) catch |e| log.fatal("listen server tcp: {s}: {t}", .{ listen, e });
    var server = addr.listen(rt.io, .{ .mode = .stream, .reuse_address = true }) catch |e|
        log.fatal("listen server tcp: {t}", .{e});
    conn.setFastOpenListener(server.socket.handle);

    if (cert_path.len > 0 or key_path.len > 0) {
        if (cert_path.len == 0 or key_path.len == 0) log.fatal("-cert and -key must be used together", .{});
        cert_key = tls.config.CertKeyPair.fromFilePath(rt.gpa, rt.io, std.Io.Dir.cwd(), cert_path, key_path) catch |e|
            log.fatal("load certificate: {t}", .{e});
        if (cert_key.bundle.map.size == 0) log.fatal("no valid (unexpired) certificate in {s}", .{cert_path});
        log.info("[Server] using certificate {s}", .{cert_path});
    } else {
        var pem = anytls.cert.generate("anytls") catch |e| log.fatal("generate certificate: {t}", .{e});
        defer pem.deinit();
        cert_key = tls.config.CertKeyPair.fromSlice(rt.gpa, rt.io, pem.cert_pem, pem.key_pem) catch |e|
            log.fatal("load generated certificate: {t}", .{e});
    }

    while (true) {
        const stream = server.accept(rt.io) catch |e| {
            log.err("accept: {t}", .{e});
            rt.sleepMs(100);
            continue;
        };
        rt.spawn(handleTcpConnection, .{stream}) catch |e| {
            log.err("spawn: {t}", .{e});
            stream.close(rt.io);
        };
    }
}

fn handleTcpConnection(stream: net.Stream) void {
    const tc = conn.TlsConn.server(stream, &cert_key) catch |e| {
        log.debug("tls handshake: {t}", .{e});
        stream.close(rt.io);
        return;
    };
    if (!authenticate(tc)) {
        // fallback: not implemented (same as the Go server)
        log.debug("fallback: authentication failed", .{});
        tc.shutdown();
        tc.destroy();
        return;
    }
    const sess = session.Session.createServer(tc, onNewStream) catch {
        tc.shutdown();
        tc.destroy();
        return;
    };
    // The TLS handshake runs deep (certificate signing, transcript, record
    // buffers) and the stack pages it touches stay resident for the thread's
    // whole life. Run the long-lived receive loop on a fresh thread so this
    // one exits and its stack is unmapped.
    rt.spawn(session.Session.runServer, .{sess}) catch sess.runServer();
}

fn authenticate(tc: *conn.TlsConn) bool {
    var hdr: [34]u8 = undefined;
    tc.readFull(&hdr) catch return false;
    if (!std.crypto.timing_safe.eql([32]u8, hdr[0..32].*, password_sha256)) return false;
    var pad_len: usize = std.mem.readInt(u16, hdr[32..34], .big);
    var discard: [1024]u8 = undefined;
    while (pad_len > 0) {
        const n = @min(pad_len, discard.len);
        tc.readFull(discard[0..n]) catch return false;
        pad_len -= n;
    }
    return true;
}

fn onNewStream(st: *session.Stream) void {
    const dest = socksaddr.Addr.decode(st, .socks) catch |e| {
        log.debug("ReadAddrPort: {t}", .{e});
        return;
    };
    if (anytls.uot.isUotDestination(&dest)) {
        anytls.uot.serve(st);
    } else {
        proxyOutboundTcp(st, &dest);
    }
}

fn proxyOutboundTcp(st: *session.Stream, dest: *const socksaddr.Addr) void {
    const s = switch (dest.kind) {
        .fqdn => conn.dialHost(dest.fqdn(), dest.port),
        else => dest.toIpAddress().connect(rt.io, .{ .mode = .stream }),
    } catch |e| {
        log.debug("proxyOutboundTCP dial {f}: {t}", .{ dest, e });
        var buf: [320]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "dial tcp {f}: {t}", .{ dest, e }) catch "dial failed";
        st.handshakeFailure(msg);
        return;
    };
    conn.setKeepAlive(s.socket.handle);
    var tcp = conn.TcpConn.init(s);
    defer tcp.close();
    st.handshakeSuccess();
    anytls.relay.relay(&tcp, st);
}
