//! Bounded in-memory byte pipe carrying a stream's inbound PSH data from the
//! session receive loop to the stream reader. The writer blocks while the ring
//! is full (back-pressure, like Go's synchronous pipe).
//!
//! Fixed-size ring buffer, allocated on first write and kept until `deinit`,
//! so the hot path never allocates or compacts. The reader can borrow the
//! pending bytes in place (`peek` + `consume`) and write them straight to the
//! destination socket, saving one copy.
const std = @import("std");
const rt = @import("rt.zig");
const Io = std.Io;

pub const capacity: usize = 256 * 1024;

pub const Pipe = struct {
    mutex: Io.Mutex = .init,
    can_read: Io.Condition = .init,
    can_write: Io.Condition = .init,
    buf: []u8 = &.{},
    /// Read position (index into buf) and number of pending bytes.
    head: usize = 0,
    len: usize = 0,
    /// Bytes the reader has borrowed with `peek` and not yet consumed.
    borrowed: usize = 0,
    /// Writer side finished: reader drains remaining data, then sees EOF.
    eof: bool = false,
    /// Reader side closed: pending data dropped, writes fail.
    closed: bool = false,
    reader_waiting: bool = false,
    writer_waiting: bool = false,

    /// Only once neither side can touch the pipe any more.
    pub fn deinit(p: *Pipe) void {
        if (p.buf.len > 0) rt.gpa.free(p.buf);
        p.buf = &.{};
    }

    /// Single writer (the session receive loop). The copy into the ring
    /// happens outside the lock: the free region belongs to the writer until
    /// it is published by bumping `len`, so the reader is never blocked
    /// behind a memcpy.
    pub fn write(p: *Pipe, bytes_in: []const u8) error{ Closed, OutOfMemory }!void {
        var bytes = bytes_in;
        p.mutex.lockUncancelable(rt.io);
        defer p.mutex.unlock(rt.io);
        if (p.buf.len == 0 and !p.closed and !p.eof) p.buf = try rt.gpa.alloc(u8, capacity);
        while (bytes.len > 0) {
            while (!p.closed and !p.eof and p.len == p.buf.len) {
                p.writer_waiting = true;
                p.can_write.waitUncancelable(rt.io, &p.mutex);
            }
            if (p.closed or p.eof) return error.Closed;
            const cap = p.buf.len;
            const tail = (p.head + p.len) % cap;
            const n = @min(cap - p.len, bytes.len);
            const first = @min(n, cap - tail);

            p.mutex.unlock(rt.io);
            @memcpy(p.buf[tail..][0..first], bytes[0..first]);
            if (n > first) @memcpy(p.buf[0 .. n - first], bytes[first..n]);
            p.mutex.lockUncancelable(rt.io);

            if (p.closed or p.eof) return error.Closed; // closeRead reset the ring meanwhile
            p.len += n;
            bytes = bytes[n..];
            if (p.reader_waiting) {
                p.reader_waiting = false;
                p.can_read.signal(rt.io);
            }
        }
    }

    /// Blocks until data is pending; returns a contiguous run of it, borrowed
    /// until `consume`. Empty slice on EOF / closed.
    pub fn peek(p: *Pipe) []const u8 {
        p.mutex.lockUncancelable(rt.io);
        defer p.mutex.unlock(rt.io);
        while (!p.closed and p.len == 0 and !p.eof) {
            p.reader_waiting = true;
            p.can_read.waitUncancelable(rt.io, &p.mutex);
        }
        if (p.closed or p.len == 0) return &.{};
        const n = @min(p.len, p.buf.len - p.head);
        p.borrowed = n;
        return p.buf[p.head..][0..n];
    }

    /// Like `peek` but returns all pending bytes, as up to two slices (the
    /// ring may wrap). Both empty on EOF / closed.
    pub fn peek2(p: *Pipe) [2][]const u8 {
        p.mutex.lockUncancelable(rt.io);
        defer p.mutex.unlock(rt.io);
        while (!p.closed and p.len == 0 and !p.eof) {
            p.reader_waiting = true;
            p.can_read.waitUncancelable(rt.io, &p.mutex);
        }
        if (p.closed or p.len == 0) return .{ &.{}, &.{} };
        const first = @min(p.len, p.buf.len - p.head);
        p.borrowed = p.len;
        return .{ p.buf[p.head..][0..first], p.buf[0 .. p.len - first] };
    }

    /// Release `n` bytes returned by `peek`/`peek2`.
    pub fn consume(p: *Pipe, n: usize) void {
        p.mutex.lockUncancelable(rt.io);
        defer p.mutex.unlock(rt.io);
        std.debug.assert(n <= p.borrowed);
        p.borrowed = 0;
        if (p.closed) return;
        p.head = (p.head + n) % p.buf.len;
        p.len -= n;
        // Note: never "rewind" head to 0 when the ring drains: the writer may
        // be copying into the region after head+len outside the lock.
        if (p.writer_waiting) {
            p.writer_waiting = false;
            p.can_write.signal(rt.io);
        }
    }

    /// Copying read. Returns 0 on EOF / closed.
    pub fn read(p: *Pipe, out: []u8) usize {
        if (out.len == 0) return 0;
        const s = p.peek();
        const n = @min(out.len, s.len);
        @memcpy(out[0..n], s[0..n]);
        if (s.len > 0) p.consume(n);
        return n;
    }

    pub fn closeWrite(p: *Pipe) void {
        p.mutex.lockUncancelable(rt.io);
        defer p.mutex.unlock(rt.io);
        p.eof = true;
        p.can_read.broadcast(rt.io);
        p.can_write.broadcast(rt.io);
    }

    /// Drops pending data. The ring itself is kept until `deinit`: the reader
    /// may still be using a borrowed slice.
    pub fn closeRead(p: *Pipe) void {
        p.mutex.lockUncancelable(rt.io);
        defer p.mutex.unlock(rt.io);
        p.closed = true;
        p.head = 0;
        p.len = 0;
        p.can_read.broadcast(rt.io);
        p.can_write.broadcast(rt.io);
    }
};

test "pipe ring wraps and borrows" {
    rt.init(std.testing.io, std.testing.allocator);
    var p: Pipe = .{};
    defer p.deinit();
    var big: [capacity - 10]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @truncate(i);
    try p.write(&big);
    var out: [capacity]u8 = undefined;
    try std.testing.expectEqual(big.len, p.read(&out));
    try p.write("0123456789abcdefghij"); // wraps
    const s1 = p.peek();
    try std.testing.expectEqualStrings("0123456789", s1);
    p.consume(s1.len);
    try std.testing.expectEqual(@as(usize, 10), p.read(&out));
    try std.testing.expectEqualStrings("abcdefghij", out[0..10]);
    p.closeWrite();
    try std.testing.expectEqual(@as(usize, 0), p.read(&out));
}
