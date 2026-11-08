//! Session layer: frames, streams, multiplexing, client session pool.
//! Port of proxy/session/{frame,session,stream,client}.go.
const std = @import("std");
const rt = @import("rt.zig");
const log = @import("log.zig");
const padding = @import("padding.zig");
const stringmap = @import("stringmap.zig");
const Pipe = @import("pipe.zig").Pipe;
const TlsConn = @import("conn.zig").TlsConn;
const Io = std.Io;

/// Value of the `client` key sent in cmdSettings (see docs/client-name.md).
pub const program_version_name = "anytls-zig/0.1.0";

/// CLIENT_DEBUG_PADDING_SCHEME=1: ignore cmdUpdatePaddingScheme from the server.
pub var ignore_padding_updates: bool = false;

pub const cmd = struct {
    pub const waste: u8 = 0; // Paddings
    pub const syn: u8 = 1; // stream open
    pub const psh: u8 = 2; // data push
    pub const fin: u8 = 3; // stream close, a.k.a EOF mark
    pub const settings: u8 = 4; // Settings (Client send to Server)
    pub const alert: u8 = 5; // Alert
    pub const update_padding_scheme: u8 = 6; // update padding scheme
    // Since version 2
    pub const synack: u8 = 7; // Server reports to the client that the stream has been opened
    pub const heart_request: u8 = 8; // Keep alive command
    pub const heart_response: u8 = 9; // Keep alive command
    pub const server_settings: u8 = 10; // Settings (Server send to client)
};

pub const header_size = 1 + 4 + 2;
pub const max_frame_data: usize = 65535;

fn putHeader(out: []u8, command: u8, sid: u32, len: usize) void {
    out[0] = command;
    std.mem.writeInt(u32, out[1..5], sid, .big);
    std.mem.writeInt(u16, out[5..7], @intCast(len), .big);
}

/// Buffered reader of decrypted session bytes. TLS records are decrypted
/// directly into `buf` (tls.zig does that when the free space can hold a whole
/// record), and frames are parsed out of it without further copies.
const FrameReader = struct {
    conn: *TlsConn,
    buf: []u8,
    start: usize = 0,
    end: usize = 0,

    /// Free space kept at the tail so a full record decrypts in place.
    const min_free = 16 * 1024 + 256;
    const buf_len = 128 * 1024;
    comptime {
        std.debug.assert(buf_len >= max_frame_data + header_size + min_free);
    }

    fn init(conn: *TlsConn) !FrameReader {
        return .{ .conn = conn, .buf = try rt.gpa.alloc(u8, buf_len) };
    }

    fn deinit(fr: *FrameReader) void {
        rt.gpa.free(fr.buf);
    }

    fn readMore(fr: *FrameReader) !void {
        if (fr.buf.len - fr.end < min_free) {
            const n = fr.end - fr.start;
            std.mem.copyForwards(u8, fr.buf[0..n], fr.buf[fr.start..fr.end]);
            fr.start = 0;
            fr.end = n;
        }
        const got = try fr.conn.readBatch(fr.buf[fr.end..], min_free);
        if (got == 0) return error.EndOfStream;
        fr.end += got;
    }

    /// At least `n` contiguous bytes (n <= max_frame_data + header_size).
    fn fill(fr: *FrameReader, n: usize) ![]const u8 {
        while (fr.end - fr.start < n) try fr.readMore();
        return fr.buf[fr.start..][0..n];
    }

    /// Whatever is buffered, reading if nothing is.
    fn fillSome(fr: *FrameReader) ![]const u8 {
        if (fr.start == fr.end) {
            fr.start = 0;
            fr.end = 0;
            try fr.readMore();
        }
        return fr.buf[fr.start..fr.end];
    }

    fn consume(fr: *FrameReader, n: usize) void {
        fr.start += n;
        if (fr.start == fr.end) {
            fr.start = 0;
            fr.end = 0;
        }
    }
};

pub const Session = struct {
    conn: *TlsConn,
    is_client: bool,
    refs: std.atomic.Value(u32) = .init(1),
    closed: std.atomic.Value(bool) = .init(false),

    write_mutex: Io.Mutex = .init,
    streams_mutex: Io.Mutex = .init,
    streams: std.AutoHashMapUnmanaged(u32, *Stream) = .empty,
    next_stream_id: std.atomic.Value(u32) = .init(0),
    peer_version: std.atomic.Value(u8) = .init(0),

    // client write state (guarded by write_mutex)
    send_padding: bool = false,
    buffering: bool = false,
    buffer: std.ArrayList(u8) = .empty,
    pkt_counter: u32 = 0,

    // pool (seq is immutable after creation; idle_since guarded by Client.mutex)
    seq: u64 = 0,
    idle_since_ms: i64 = 0,
    /// v2: if non-zero and passed, the session is considered stuck (no cmdSYNACK).
    syn_deadline_ms: std.atomic.Value(i64) = .init(0),
    client: ?*Client = null,

    // server
    on_new_stream: ?*const fn (*Stream) void = null,

    pub fn createClient(conn: *TlsConn, client: *Client) !*Session {
        const s = try rt.gpa.create(Session);
        s.* = .{ .conn = conn, .is_client = true, .send_padding = true, .client = client };
        return s;
    }

    pub fn createServer(conn: *TlsConn, on_new_stream: *const fn (*Stream) void) !*Session {
        const s = try rt.gpa.create(Session);
        s.* = .{ .conn = conn, .is_client = false, .on_new_stream = on_new_stream };
        return s;
    }

    pub fn acquire(s: *Session) void {
        _ = s.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(s: *Session) void {
        if (s.refs.fetchSub(1, .acq_rel) != 1) return;
        s.conn.destroy();
        s.streams.deinit(rt.gpa);
        s.buffer.deinit(rt.gpa);
        rt.gpa.destroy(s);
    }

    pub fn isClosed(s: *const Session) bool {
        return s.closed.load(.acquire);
    }

    pub fn peerVersion(s: *const Session) u8 {
        return s.peer_version.load(.acquire);
    }

    /// Client: queue cmdSettings (buffered until first stream data) and start
    /// the receive loop thread, which owns the initial reference.
    pub fn runClient(s: *Session) void {
        const pf = padding.load();
        var buf: [256]u8 = undefined;
        const settings = std.fmt.bufPrint(&buf, "v=2\nclient={s}\npadding-md5={s}", .{ program_version_name, &pf.md5_hex }) catch unreachable;
        s.write_mutex.lockUncancelable(rt.io);
        s.buffering = true;
        s.write_mutex.unlock(rt.io);
        s.writeControlFrame(cmd.settings, 0, settings) catch {};
        rt.spawn(recvThread, .{s}) catch {
            s.close();
            s.release();
        };
    }

    fn recvThread(s: *Session) void {
        s.recvLoop();
    }

    /// Server: run the receive loop in the calling thread. Consumes the
    /// initial reference.
    pub fn runServer(s: *Session) void {
        s.recvLoop();
    }

    /// Close the session and all its streams. Idempotent.
    pub fn close(s: *Session) void {
        if (s.closed.swap(true, .acq_rel)) return;
        s.conn.shutdown();
        if (s.client) |c| c.onSessionDie(s);
        var list: std.ArrayList(*Stream) = .empty;
        defer list.deinit(rt.gpa);
        s.streams_mutex.lockUncancelable(rt.io);
        var it = s.streams.valueIterator();
        while (it.next()) |v| list.append(rt.gpa, v.*) catch {};
        s.streams.clearRetainingCapacity();
        s.streams_mutex.unlock(rt.io);
        for (list.items) |st| {
            st.closeLocally();
            st.release(); // map reference
        }
    }

    /// OpenStream (client).
    pub fn openStream(s: *Session) !*Stream {
        if (s.isClosed()) return error.SessionClosed;
        const sid = s.next_stream_id.fetchAdd(1, .monotonic) + 1;
        const st = try Stream.create(s, sid);

        if (sid >= 2 and s.peerVersion() >= 2) {
            s.syn_deadline_ms.store(rt.nowMs() + 3000, .release);
        }

        s.streams_mutex.lockUncancelable(rt.io);
        if (s.isClosed()) {
            s.streams_mutex.unlock(rt.io);
            st.refs.store(1, .monotonic);
            st.release();
            return error.SessionClosed;
        }
        s.streams.put(rt.gpa, sid, st) catch |e| {
            s.streams_mutex.unlock(rt.io);
            st.refs.store(1, .monotonic);
            st.release();
            return e;
        };
        s.streams_mutex.unlock(rt.io);

        s.writeControlFrame(cmd.syn, sid, "") catch |e| {
            // session was closed by writeControlFrame; that dropped the map ref
            st.release();
            return e;
        };

        s.write_mutex.lockUncancelable(rt.io);
        s.buffering = false; // the proxy writes its SocksAddr next, flushing the buffer
        s.write_mutex.unlock(rt.io);
        return st;
    }

    fn lookupStream(s: *Session, sid: u32) ?*Stream {
        s.streams_mutex.lockUncancelable(rt.io);
        defer s.streams_mutex.unlock(rt.io);
        const st = s.streams.get(sid) orelse return null;
        st.acquire();
        return st;
    }

    fn recvLoop(s: *Session) void {
        defer {
            s.close();
            s.release();
        }
        var fr = FrameReader.init(s.conn) catch return;
        defer fr.deinit();
        var received_settings = false;

        while (!s.isClosed()) {
            const hdr = fr.fill(header_size) catch |e| {
                log.debug("session recv: {t}", .{e});
                return;
            };
            const command = hdr[0];
            const sid = std.mem.readInt(u32, hdr[1..5], .big);
            const len = std.mem.readInt(u16, hdr[5..7], .big);
            fr.consume(header_size);

            if (command == cmd.psh) {
                // Hot path: hand the payload to the stream as it arrives,
                // straight out of the decrypted record buffer.
                const st = if (len > 0) s.lookupStream(sid) else null;
                defer if (st) |x| x.release();
                var remaining: usize = len;
                var ok = true;
                while (remaining > 0) {
                    const avail = fr.fillSome() catch |e| {
                        log.debug("session recv body: {t}", .{e});
                        return;
                    };
                    const n = @min(avail.len, remaining);
                    if (ok) if (st) |x| {
                        x.pipe.write(avail[0..n]) catch {
                            ok = false;
                        };
                    };
                    fr.consume(n);
                    remaining -= n;
                }
                continue;
            }

            // Unlike the Go code we always consume the payload, so a peer that
            // attaches data to an unexpected command cannot desync us.
            const data = fr.fill(len) catch |e| {
                log.debug("session recv body: {t}", .{e});
                return;
            };
            defer fr.consume(len);

            switch (command) {
                cmd.syn => { // server only
                    if (!s.is_client and !received_settings) {
                        s.writeControlFrame(cmd.alert, 0, "client did not send its settings") catch {};
                        return;
                    }
                    s.handleSyn(sid);
                },
                cmd.synack => { // client only
                    s.syn_deadline_ms.store(0, .release);
                    if (len > 0) {
                        if (s.lookupStream(sid)) |st| {
                            defer st.release();
                            log.debug("stream {d} remote error: {s}", .{ sid, data });
                            st.closeWithError();
                        }
                    }
                },
                cmd.fin => {
                    s.streams_mutex.lockUncancelable(rt.io);
                    const kv = s.streams.fetchRemove(sid);
                    s.streams_mutex.unlock(rt.io);
                    if (kv) |e| {
                        e.value.closeLocally();
                        e.value.release(); // map reference
                    }
                },
                cmd.waste => {},
                cmd.settings => if (len > 0 and !s.is_client) {
                    received_settings = true;
                    const pf = padding.load();
                    const md5 = stringmap.get(data, "padding-md5") orelse "";
                    if (!std.mem.eql(u8, md5, &pf.md5_hex)) {
                        s.writeControlFrame(cmd.update_padding_scheme, 0, pf.raw) catch return;
                    }
                    if (stringmap.atoi(stringmap.get(data, "v"))) |v| {
                        if (v >= 2) {
                            s.peer_version.store(@intCast(@min(v, 255)), .release);
                            s.writeControlFrame(cmd.server_settings, 0, "v=2") catch return;
                        }
                    }
                },
                cmd.alert => if (len > 0) {
                    if (s.is_client) log.err("[Alert from server] {s}", .{data});
                    return;
                },
                cmd.update_padding_scheme => if (len > 0 and s.is_client and !ignore_padding_updates) {
                    var digest: [16]u8 = undefined;
                    std.crypto.hash.Md5.hash(data, &digest, .{});
                    if (padding.update(rt.gpa, data)) {
                        log.info("[Update padding succeed] {x}", .{&digest});
                    } else {
                        log.warn("[Update padding failed] {x}", .{&digest});
                    }
                },
                cmd.heart_request => {
                    s.writeControlFrame(cmd.heart_response, sid, "") catch return;
                },
                cmd.heart_response => {},
                cmd.server_settings => if (len > 0 and s.is_client) {
                    if (stringmap.atoi(stringmap.get(data, "v"))) |v| {
                        s.peer_version.store(@intCast(std.math.clamp(v, 0, 255)), .release);
                    }
                },
                else => {}, // unknown command: payload already discarded
            }
        }
    }

    fn handleSyn(s: *Session, sid: u32) void {
        s.streams_mutex.lockUncancelable(rt.io);
        if (s.streams.contains(sid)) {
            s.streams_mutex.unlock(rt.io);
            return;
        }
        const st = Stream.create(s, sid) catch {
            s.streams_mutex.unlock(rt.io);
            return;
        };
        s.streams.put(rt.gpa, sid, st) catch {
            s.streams_mutex.unlock(rt.io);
            st.refs.store(1, .monotonic);
            st.release();
            return;
        };
        s.streams_mutex.unlock(rt.io);
        rt.spawn(streamThread, .{st}) catch {
            st.close();
            st.release();
        };
    }

    fn streamThread(st: *Stream) void {
        defer {
            st.close();
            st.release();
        }
        if (st.sess.on_new_stream) |f| f(st);
    }

    /// Stream closed by us: notify the peer with cmdFIN (unless the session is closed).
    fn streamClosed(s: *Session, sid: u32) void {
        if (s.isClosed()) return;
        s.writeControlFrame(cmd.fin, sid, "") catch {};
        s.streams_mutex.lockUncancelable(rt.io);
        const kv = s.streams.fetchRemove(sid);
        s.streams_mutex.unlock(rt.io);
        if (kv) |e| e.value.release();
    }

    pub fn writeControlFrame(s: *Session, command: u8, sid: u32, data: []const u8) !void {
        const n = @min(data.len, max_frame_data);
        var hdr: [header_size]u8 = undefined;
        putHeader(&hdr, command, sid, n);
        s.writeConn(&.{ &hdr, data[0..n] }) catch |e| {
            s.close();
            return e;
        };
    }

    pub fn writeDataFrame(s: *Session, sid: u32, data: []const u8) !void {
        var rest = data;
        while (true) {
            const n = @min(rest.len, max_frame_data);
            var hdr: [header_size]u8 = undefined;
            putHeader(&hdr, cmd.psh, sid, n);
            try s.writeConn(&.{ &hdr, rest[0..n] });
            rest = rest[n..];
            if (rest.len == 0) break;
        }
    }

    /// writeConn: buffering + padding strategy (see docs/protocol.md).
    /// `parts` form one logical write (usually frame header + payload).
    fn writeConn(s: *Session, parts: []const []const u8) !void {
        s.write_mutex.lockUncancelable(rt.io);
        defer s.write_mutex.unlock(rt.io);
        if (s.isClosed()) return error.SessionClosed;

        if (s.buffering) {
            for (parts) |p| try s.buffer.appendSlice(rt.gpa, p);
            return;
        }
        // Fast path (after the padding phase, nothing buffered): gather the
        // parts straight into TLS records, no intermediate copy.
        if (!s.send_padding and s.buffer.items.len == 0) {
            return s.conn.writeVecAll(parts);
        }
        // Slow path (first packets only): the padding logic needs one
        // contiguous slice.
        for (parts) |p| try s.buffer.appendSlice(rt.gpa, p);
        const owned = try s.buffer.toOwnedSlice(rt.gpa);
        defer rt.gpa.free(owned);
        var b: []const u8 = owned;

        if (s.send_padding) {
            s.pkt_counter += 1;
            const pkt = s.pkt_counter;
            const pf = padding.load();
            if (pkt < pf.stop) {
                var sizes_buf: [padding.max_sizes]i32 = undefined;
                const sizes = pf.generate(pkt, &sizes_buf);
                for (sizes) |l_i| {
                    const remain = b.len;
                    if (l_i == padding.check_mark) {
                        if (remain == 0) break else continue;
                    }
                    const l: usize = @intCast(l_i);
                    if (remain > l) { // this packet is all payload
                        try s.conn.writeAll(b[0..l]);
                        b = b[l..];
                    } else if (remain > 0) { // padding + last part of payload
                        const pad_len: isize = @as(isize, @intCast(l)) - @as(isize, @intCast(remain)) - header_size;
                        if (pad_len > 0) {
                            const pl: usize = @min(@as(usize, @intCast(pad_len)), max_frame_data);
                            const tmp = try rt.gpa.alloc(u8, remain + header_size + pl);
                            defer rt.gpa.free(tmp);
                            @memcpy(tmp[0..remain], b);
                            putHeader(tmp[remain..], cmd.waste, 0, pl);
                            @memset(tmp[remain + header_size ..], 0);
                            try s.conn.writeAll(tmp);
                        } else {
                            try s.conn.writeAll(b);
                        }
                        b = b[remain..];
                    } else { // this packet is all padding
                        const pl: usize = @min(l, max_frame_data);
                        const tmp = try rt.gpa.alloc(u8, header_size + pl);
                        defer rt.gpa.free(tmp);
                        putHeader(tmp, cmd.waste, 0, pl);
                        @memset(tmp[header_size..], 0);
                        try s.conn.writeAll(tmp);
                    }
                }
                // maybe still remain payload to write
                if (b.len > 0) try s.conn.writeAll(b);
                return;
            } else {
                s.send_padding = false;
            }
        }
        try s.conn.writeAll(b);
    }
};

pub const Stream = struct {
    id: u32,
    sess: *Session,
    pipe: Pipe = .{},
    /// One reference for the session's stream map, one for the user.
    refs: std.atomic.Value(u32) = .init(2),
    died: std.atomic.Value(bool) = .init(false),
    reported: std.atomic.Value(bool) = .init(false),

    fn create(sess: *Session, id: u32) !*Stream {
        const st = try rt.gpa.create(Stream);
        st.* = .{ .id = id, .sess = sess };
        sess.acquire();
        return st;
    }

    pub fn acquire(st: *Stream) void {
        _ = st.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(st: *Stream) void {
        if (st.refs.fetchSub(1, .acq_rel) != 1) return;
        st.pipe.deinit();
        const sess = st.sess;
        rt.gpa.destroy(st);
        sess.release();
    }

    /// 0 = EOF (peer FIN, local close, or session closed).
    pub fn read(st: *Stream, buf: []u8) !usize {
        return st.pipe.read(buf);
    }

    /// Zero-copy read: borrow pending bytes (empty = EOF), then `consume`.
    pub fn peek(st: *Stream) []const u8 {
        return st.pipe.peek();
    }

    pub fn peek2(st: *Stream) [2][]const u8 {
        return st.pipe.peek2();
    }

    pub fn consume(st: *Stream, n: usize) void {
        st.pipe.consume(n);
    }

    pub fn readFull(st: *Stream, buf: []u8) !void {
        var off: usize = 0;
        while (off < buf.len) {
            const n = st.pipe.read(buf[off..]);
            if (n == 0) return error.EndOfStream;
            off += n;
        }
    }

    pub fn writeAll(st: *Stream, data: []const u8) !void {
        if (st.died.load(.acquire)) return error.StreamClosed;
        if (data.len == 0) return;
        try st.sess.writeDataFrame(st.id, data);
    }

    /// Close (sends cmdFIN to the peer). Idempotent.
    pub fn close(st: *Stream) void {
        st.closeWithError();
    }

    /// relay interface
    pub fn abort(st: *Stream) void {
        st.close();
    }

    fn closeWithError(st: *Stream) void {
        if (st.died.swap(true, .acq_rel)) return;
        st.pipe.closeRead();
        st.sess.streamClosed(st.id);
        st.dieHook();
    }

    /// Close without notifying the peer (peer FIN or session close): pending
    /// data is still delivered to the reader, then EOF.
    fn closeLocally(st: *Stream) void {
        if (st.died.swap(true, .acq_rel)) return;
        st.pipe.closeWrite();
        st.dieHook();
    }

    fn dieHook(st: *Stream) void {
        if (st.sess.client) |c| c.onStreamDie(st.sess);
    }

    /// Server: report outbound connect success (cmdSYNACK, v2 only).
    pub fn handshakeSuccess(st: *Stream) void {
        if (st.reported.swap(true, .acq_rel)) return;
        if (st.sess.peerVersion() >= 2) st.sess.writeControlFrame(cmd.synack, st.id, "") catch {};
    }

    /// Server: report outbound connect failure (cmdSYNACK with message, v2 only).
    pub fn handshakeFailure(st: *Stream, msg: []const u8) void {
        if (st.reported.swap(true, .acq_rel)) return;
        if (st.sess.peerVersion() >= 2) st.sess.writeControlFrame(cmd.synack, st.id, msg) catch {};
    }

    /// Close + drop the user reference.
    pub fn deinit(st: *Stream) void {
        st.close();
        st.release();
    }
};

pub const DialFn = *const fn (ctx: *anyopaque) anyerror!*TlsConn;

/// Client session pool (proxy/session/client.go).
pub const Client = struct {
    mutex: Io.Mutex = .init,
    sessions: std.AutoHashMapUnmanaged(u64, *Session) = .empty,
    /// Idle sessions sorted by ascending seq; reuse takes the newest (last).
    idle: std.ArrayList(*Session) = .empty,
    seq_counter: u64 = 0,
    dial: DialFn,
    dial_ctx: *anyopaque,
    idle_check_interval_ms: i64,
    idle_timeout_ms: i64,
    min_idle: usize,
    disable_reuse: bool,
    debug_pool: bool = false,

    pub fn create(dial: DialFn, dial_ctx: *anyopaque, idle_check_interval_ms_in: i64, idle_timeout_ms_in: i64, min_idle: usize, disable_reuse: bool) !*Client {
        const c = try rt.gpa.create(Client);
        c.* = .{
            .dial = dial,
            .dial_ctx = dial_ctx,
            .idle_check_interval_ms = if (idle_check_interval_ms_in <= 5000) 30_000 else idle_check_interval_ms_in,
            .idle_timeout_ms = if (idle_timeout_ms_in <= 5000) 30_000 else idle_timeout_ms_in,
            .min_idle = min_idle,
            .disable_reuse = disable_reuse,
        };
        try rt.spawn(maintenanceThread, .{c});
        return c;
    }

    /// CreateStream: reuse the newest idle session, or dial a new one.
    pub fn createStream(c: *Client) !*Stream {
        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            var reused = false;
            const sess = blk: {
                if (!c.disable_reuse) {
                    if (c.getIdleSession()) |s| {
                        reused = true;
                        break :blk s;
                    }
                }
                break :blk try c.createSession();
            };
            defer sess.release(); // caller reference; the stream holds its own
            if (c.debug_pool) log.info("{s} session: {d}", .{ if (reused) "get" else "create", sess.seq });
            const st = sess.openStream() catch |e| {
                sess.close();
                // An idle session may have died under us: retry once with a fresh one.
                if (reused and attempt == 0) continue;
                return e;
            };
            return st;
        }
    }

    fn getIdleSession(c: *Client) ?*Session {
        c.mutex.lockUncancelable(rt.io);
        defer c.mutex.unlock(rt.io);
        const s = c.idle.pop() orelse return null;
        s.acquire();
        return s;
    }

    fn createSession(c: *Client) !*Session {
        const conn = try c.dial(c.dial_ctx);
        const s = Session.createClient(conn, c) catch |e| {
            conn.shutdown();
            conn.destroy();
            return e;
        };
        c.mutex.lockUncancelable(rt.io);
        c.seq_counter += 1;
        s.seq = c.seq_counter;
        c.sessions.put(rt.gpa, s.seq, s) catch |e| {
            c.mutex.unlock(rt.io);
            s.release();
            return e;
        };
        s.acquire(); // map reference
        c.mutex.unlock(rt.io);
        s.acquire(); // caller reference
        s.runClient(); // recv thread takes the initial reference
        return s;
    }

    /// Stream died: if its session is still healthy put it in the idle pool.
    fn onStreamDie(c: *Client, s: *Session) void {
        if (s.isClosed()) return;
        if (c.disable_reuse) {
            s.close();
            return;
        }
        c.mutex.lockUncancelable(rt.io);
        defer c.mutex.unlock(rt.io);
        if (s.isClosed() or !c.sessions.contains(s.seq)) return;
        for (c.idle.items) |x| if (x == s) return;
        s.idle_since_ms = rt.nowMs();
        var i: usize = c.idle.items.len;
        while (i > 0 and c.idle.items[i - 1].seq > s.seq) i -= 1;
        c.idle.insert(rt.gpa, i, s) catch {};
        if (c.debug_pool) log.info("put session: {d}", .{s.seq});
    }

    fn onSessionDie(c: *Client, s: *Session) void {
        c.mutex.lockUncancelable(rt.io);
        for (c.idle.items, 0..) |x, i| {
            if (x == s) {
                _ = c.idle.orderedRemove(i);
                break;
            }
        }
        const removed = c.sessions.remove(s.seq);
        c.mutex.unlock(rt.io);
        if (c.debug_pool) log.info("session died: {d}", .{s.seq});
        if (removed) s.release(); // map reference
    }

    fn maintenanceThread(c: *Client) void {
        var last_cleanup = rt.nowMs();
        while (true) {
            rt.sleepMs(500);
            c.checkSynTimeouts();
            const now = rt.nowMs();
            if (!c.disable_reuse and now - last_cleanup >= c.idle_check_interval_ms) {
                last_cleanup = now;
                c.idleCleanup(now - c.idle_timeout_ms);
            }
        }
    }

    /// v2 stuck-tunnel detection: no cmdSYNACK within 3s of opening a stream.
    fn checkSynTimeouts(c: *Client) void {
        var victims: std.ArrayList(*Session) = .empty;
        defer victims.deinit(rt.gpa);
        const now = rt.nowMs();
        c.mutex.lockUncancelable(rt.io);
        var it = c.sessions.valueIterator();
        while (it.next()) |v| {
            const d = v.*.syn_deadline_ms.load(.acquire);
            if (d != 0 and now > d) {
                v.*.acquire();
                victims.append(rt.gpa, v.*) catch v.*.release();
            }
        }
        c.mutex.unlock(rt.io);
        for (victims.items) |s| {
            log.debug("session {d}: no cmdSYNACK in time, closing", .{s.seq});
            s.close();
            s.release();
        }
    }

    /// idleCleanupExpTime: newest first; keep min_idle sessions, close expired.
    fn idleCleanup(c: *Client, exp_ms: i64) void {
        var victims: std.ArrayList(*Session) = .empty;
        defer victims.deinit(rt.gpa);
        var active: usize = 0;
        c.mutex.lockUncancelable(rt.io);
        var i: usize = c.idle.items.len;
        while (i > 0) {
            i -= 1;
            const s = c.idle.items[i];
            if (s.idle_since_ms >= exp_ms) {
                active += 1;
                continue;
            }
            if (active < c.min_idle) {
                s.idle_since_ms = rt.nowMs();
                active += 1;
                continue;
            }
            s.acquire();
            victims.append(rt.gpa, s) catch {
                s.release();
                continue;
            };
            _ = c.idle.orderedRemove(i);
        }
        c.mutex.unlock(rt.io);
        for (victims.items) |s| {
            if (c.debug_pool) log.info("local cleanup session: {d}", .{s.seq});
            s.close();
            s.release();
        }
    }
};
