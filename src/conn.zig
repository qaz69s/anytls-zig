//! Connection wrappers: TLS over TCP (tls.zig), plain TCP, and a buffered TCP
//! reader used by the client inbound for protocol sniffing.
const std = @import("std");
const tls = @import("tls");
const rt = @import("rt.zig");
const net = std.Io.net;

pub const TlsConn = struct {
    stream: net.Stream,
    reader: net.Stream.Reader,
    writer: net.Stream.Writer,
    rng_impl: std.Random.IoSource,
    conn: tls.Connection,
    shut: std.atomic.Value(bool) = .init(false),
    /// Ciphertext buffers. Bigger than tls.zig's minimum so one recv/send
    /// syscall moves several 16 KiB records.
    in_buf: [in_buf_len]u8,
    out_buf: [out_buf_len]u8,

    pub const in_buf_len = 4 * tls.input_buffer_len;
    pub const out_buf_len = 4 * tls.output_buffer_len;

    fn alloc(stream: net.Stream) !*TlsConn {
        setNoDelay(stream);
        const self = try rt.gpa.create(TlsConn);
        self.stream = stream;
        self.shut = .init(false);
        self.reader = stream.reader(rt.io, &self.in_buf);
        self.writer = stream.writer(rt.io, &self.out_buf);
        self.rng_impl = .{ .io = rt.io };
        return self;
    }

    /// Client handshake. `host` empty => no SNI. Certificate is NOT verified
    /// (InsecureSkipVerify, like the reference Go client). On error the stream
    /// is NOT closed (caller owns it).
    pub fn client(stream: net.Stream, host: []const u8) !*TlsConn {
        const self = try alloc(stream);
        errdefer rt.gpa.destroy(self);
        self.conn = try tls.client(&self.reader.interface, &self.writer.interface, .{
            .host = host,
            .root_ca = .empty,
            .insecure_skip_verify = true,
            // Like Go: prefer AES-GCM when the CPU accelerates it, else ChaCha20.
            .cipher_suites = tls.config.cipher_suites.preferred(),
            .now = std.Io.Clock.real.now(rt.io),
            .rng = self.rng_impl.interface(),
        });
        return self;
    }

    /// Server handshake (TLS 1.3).
    pub fn server(stream: net.Stream, auth: *tls.config.CertKeyPair) !*TlsConn {
        const self = try alloc(stream);
        errdefer rt.gpa.destroy(self);
        self.conn = try tls.server(&self.reader.interface, &self.writer.interface, .{
            .auth = auth,
            .now = std.Io.Clock.real.now(rt.io),
            .rng = self.rng_impl.interface(),
        });
        return self;
    }

    /// 0 = EOF.
    pub fn read(self: *TlsConn, buf: []u8) !usize {
        return self.conn.read(buf);
    }

    /// Read at least one record, then keep decrypting records that are
    /// already buffered (no further syscall) while at least `min_room` bytes
    /// of `buf` remain. 0 = EOF.
    pub fn readBatch(self: *TlsConn, buf: []u8, min_room: usize) !usize {
        var n = try self.conn.read(buf);
        if (n == 0) return 0;
        while (buf.len - n >= min_room and self.conn.readReady()) {
            const m = try self.conn.read(buf[n..]);
            if (m == 0) break;
            n += m;
        }
        return n;
    }

    pub fn readFull(self: *TlsConn, buf: []u8) !void {
        var off: usize = 0;
        while (off < buf.len) {
            const n = try self.conn.read(buf[off..]);
            if (n == 0) return error.EndOfStream;
            off += n;
        }
    }

    /// Each call produces as many TLS records as needed (<=16 KiB plaintext each),
    /// flushed with as few syscalls as possible.
    pub fn writeAll(self: *TlsConn, data: []const u8) !void {
        try self.writeVecAll(&.{data});
    }

    /// Gather-write: `parts` are concatenated into full-size TLS records.
    pub fn writeVecAll(self: *TlsConn, parts: []const []const u8) !void {
        if (self.shut.load(.acquire)) return error.ConnectionClosed;
        try self.conn.writeVecAll(parts);
    }

    /// Unblock any thread blocked in read/write. Safe to call many times.
    pub fn shutdown(self: *TlsConn) void {
        if (self.shut.swap(true, .acq_rel)) return;
        self.stream.shutdown(rt.io, .both) catch {};
    }

    /// Close the socket and free. Only when no other thread uses the conn.
    pub fn destroy(self: *TlsConn) void {
        self.stream.close(rt.io);
        rt.gpa.destroy(self);
    }
};

/// TCP_NODELAY (Go's default for every TCP connection). Best effort.
pub fn setNoDelay(stream: net.Stream) void {
    const one: c_int = 1;
    std.posix.setsockopt(stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

/// Plain TCP endpoint with an optional small read-ahead buffer.
pub const TcpConn = struct {
    stream: net.Stream,
    buf: [1024]u8 = undefined,
    start: usize = 0,
    end: usize = 0,

    pub fn init(stream: net.Stream) TcpConn {
        return .{ .stream = stream };
    }

    fn rawRead(self: *TcpConn, out: []u8) !usize {
        var vec: [1][]u8 = .{out};
        return self.stream.read(rt.io, &vec) catch |e| switch (e) {
            error.ConnectionResetByPeer => 0,
            else => return e,
        };
    }

    /// 0 = EOF.
    pub fn read(self: *TcpConn, out: []u8) !usize {
        if (self.start < self.end) {
            const n = @min(out.len, self.end - self.start);
            @memcpy(out[0..n], self.buf[self.start..][0..n]);
            self.start += n;
            return n;
        }
        return self.rawRead(out);
    }

    pub fn readFull(self: *TcpConn, out: []u8) !void {
        var off: usize = 0;
        while (off < out.len) {
            const n = try self.read(out[off..]);
            if (n == 0) return error.EndOfStream;
            off += n;
        }
    }

    pub fn readByte(self: *TcpConn) !u8 {
        const c = try self.peekByte();
        self.start += 1;
        return c;
    }

    /// Peek one byte without consuming it.
    pub fn peekByte(self: *TcpConn) !u8 {
        if (self.start >= self.end) {
            self.start = 0;
            self.end = try self.rawRead(&self.buf);
            if (self.end == 0) return error.EndOfStream;
        }
        return self.buf[self.start];
    }

    /// Read a line terminated by "\n" (CRLF stripped). Uses the internal buffer.
    pub fn readLine(self: *TcpConn, out: []u8) ![]u8 {
        var n: usize = 0;
        while (true) {
            const c = try self.readByte();
            if (c == '\n') break;
            if (n >= out.len) return error.LineTooLong;
            out[n] = c;
            n += 1;
        }
        if (n > 0 and out[n - 1] == '\r') n -= 1;
        return out[0..n];
    }

    pub fn writeAll(self: *TcpConn, data: []const u8) !void {
        var w = self.stream.writer(rt.io, &.{});
        w.interface.writeAll(data) catch return error.WriteFailed;
    }

    /// One writev for several slices (empty slices allowed).
    pub fn writeVecAll(self: *TcpConn, parts: []const []const u8) !void {
        var w = self.stream.writer(rt.io, &.{});
        var vec: [4][]const u8 = undefined;
        @memcpy(vec[0..parts.len], parts);
        w.interface.writeVecAll(vec[0..parts.len]) catch return error.WriteFailed;
    }

    /// Unblock pending reads/writes from other threads.
    pub fn abort(self: *TcpConn) void {
        self.stream.shutdown(rt.io, .both) catch {};
    }

    pub fn close(self: *TcpConn) void {
        self.stream.close(rt.io);
    }
};

/// Resolve + connect "host:port" style destination.
pub fn dialHost(host: []const u8, port: u16) !net.Stream {
    var h = host;
    if (h.len >= 2 and h[0] == '[' and h[h.len - 1] == ']') h = h[1 .. h.len - 1];
    if (net.IpAddress.parse(h, port)) |addr| {
        return addr.connect(rt.io, .{ .mode = .stream });
    } else |_| {}
    const hn = try net.HostName.init(h);
    return hn.connect(rt.io, port, .{ .mode = .stream });
}
