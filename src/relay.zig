//! Bidirectional copy between two endpoints (thread per direction).
//! An endpoint is a pointer type with:
//!   read([]u8) !usize  (0 = EOF), writeAll([]const u8) !void, abort() void.
//! When either direction ends, both endpoints are aborted (like sing's
//! bufio.CopyConn closing both sides), then the helper thread is joined.
const std = @import("std");
const rt = @import("rt.zig");

/// 4 * 16 KiB - 7: a full read plus the 7-byte anytls frame header fills
/// exactly four maximum-size TLS records.
pub const buffer_size = 4 * 16 * 1024 - 7;

fn Copier(comptime Src: type, comptime Dst: type) type {
    return struct {
        fn run(src: Src, dst: Dst) void {
            if (comptime @hasDecl(@typeInfo(Src).pointer.child, "peek")) {
                // Zero-copy source (session stream): write straight out of
                // its receive ring.
                while (true) {
                    const parts = src.peek2();
                    const total = parts[0].len + parts[1].len;
                    if (total == 0) break;
                    const ok = if (dst.writeVecAll(&parts)) |_| true else |_| false;
                    src.consume(total);
                    if (!ok) break;
                }
                src.abort();
                dst.abort();
                return;
            }
            var buf: [buffer_size]u8 = undefined;
            while (true) {
                const n = src.read(&buf) catch break;
                if (n == 0) break;
                dst.writeAll(buf[0..n]) catch break;
            }
            src.abort();
            dst.abort();
        }
    };
}

pub fn relay(a: anytype, b: anytype) void {
    const A = @TypeOf(a);
    const B = @TypeOf(b);
    const t = std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, Copier(B, A).run, .{ b, a }) catch {
        a.abort();
        b.abort();
        return;
    };
    Copier(A, B).run(a, b);
    t.join();
}
