//! Padding scheme (proxy/padding/padding.go).
const std = @import("std");
const rt = @import("rt.zig");
const stringmap = @import("stringmap.zig");

pub const check_mark: i32 = -1;

pub const default_scheme =
    \\stop=8
    \\0=30-30
    \\1=100-400
    \\2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
    \\3=9-9,500-1000
    \\4=500-1000
    \\5=500-1000
    \\6=500-1000
    \\7=500-1000
;

pub const max_sizes = 64;

pub const Factory = struct {
    raw: []const u8,
    stop: u32,
    md5_hex: [32]u8,

    /// Returns null when the scheme is malformed (no k=v lines, or no integer `stop`).
    pub fn parse(gpa: std.mem.Allocator, raw_in: []const u8) !?*Factory {
        if (stringmap.count(raw_in) == 0) return null;
        const stop = stringmap.atoi(stringmap.get(raw_in, "stop")) orelse return null;
        const f = try gpa.create(Factory);
        errdefer gpa.destroy(f);
        const raw = try gpa.dupe(u8, raw_in);
        var digest: [16]u8 = undefined;
        std.crypto.hash.Md5.hash(raw, &digest, .{});
        f.* = .{
            .raw = raw,
            .stop = @truncate(@as(u64, @bitCast(stop))), // Go: uint32(stop)
            .md5_hex = std.fmt.bytesToHex(digest, .lower),
        };
        return f;
    }

    /// GenerateRecordPayloadSizes: sizes for packet `pkt` (check_mark for "c").
    pub fn generate(f: *const Factory, pkt: u32, out: *[max_sizes]i32) []i32 {
        var key_buf: [16]u8 = undefined;
        const key = std.fmt.bufPrint(&key_buf, "{d}", .{pkt}) catch unreachable;
        const spec = stringmap.get(f.raw, key) orelse return out[0..0];
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, spec, ',');
        while (it.next()) |range| {
            if (n >= max_sizes) break;
            var parts = std.mem.splitScalar(u8, range, '-');
            const a = parts.next().?;
            if (parts.next()) |b| {
                if (parts.next() != null) continue; // Go: len(split) must be 2
                var lo = std.fmt.parseInt(i64, a, 10) catch continue;
                var hi = std.fmt.parseInt(i64, b, 10) catch continue;
                if (lo > hi) std.mem.swap(i64, &lo, &hi);
                if (lo <= 0 or hi <= 0) continue;
                if (lo == hi) {
                    out[n] = @intCast(@min(lo, std.math.maxInt(i32)));
                } else {
                    // Go: rand.Int(max-min) + min  => [min, max)
                    const span: u64 = @intCast(hi - lo);
                    const r = rt.randomInt(u64) % span;
                    out[n] = @intCast(@min(lo + @as(i64, @intCast(r)), std.math.maxInt(i32)));
                }
                n += 1;
            } else if (std.mem.eql(u8, range, "c")) {
                out[n] = check_mark;
                n += 1;
            }
        }
        return out[0..n];
    }
};

/// Process-wide scheme (DefaultPaddingFactory). Replaced factories are leaked on
/// purpose: other threads may still hold a pointer and updates are rare.
var current: std.atomic.Value(?*Factory) = .init(null);

pub fn initDefault(gpa: std.mem.Allocator) !void {
    const f = (try Factory.parse(gpa, default_scheme)).?;
    current.store(f, .release);
}

pub fn load() *const Factory {
    return current.load(.acquire).?;
}

/// UpdatePaddingScheme
pub fn update(gpa: std.mem.Allocator, raw: []const u8) bool {
    const f = (Factory.parse(gpa, raw) catch return false) orelse return false;
    current.store(f, .release);
    return true;
}

test "default md5 and sizes" {
    rt.io = std.testing.io;
    const f = (try Factory.parse(std.testing.allocator, default_scheme)).?;
    defer {
        std.testing.allocator.free(f.raw);
        std.testing.allocator.destroy(f);
    }
    try std.testing.expectEqual(@as(u32, 8), f.stop);
    var out: [max_sizes]i32 = undefined;
    const s0 = f.generate(0, &out);
    try std.testing.expectEqual(@as(usize, 1), s0.len);
    try std.testing.expectEqual(@as(i32, 30), s0[0]);
    const s2 = f.generate(2, &out);
    try std.testing.expectEqual(@as(usize, 9), s2.len);
    try std.testing.expectEqual(check_mark, s2[1]);
    try std.testing.expect(s2[0] >= 400 and s2[0] < 500);
    try std.testing.expectEqual(@as(usize, 0), f.generate(9, &out).len);
}
