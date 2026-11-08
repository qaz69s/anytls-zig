//! "key=value\n" maps used by cmdSettings / cmdServerSettings / padding scheme.
//! Mirrors util.StringMapFromBytes: lines without '=' are ignored, later keys win.
const std = @import("std");

pub fn get(bytes: []const u8, key: []const u8) ?[]const u8 {
    var result: ?[]const u8 = null;
    var it = std.mem.splitScalar(u8, bytes, '\n');
    while (it.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        if (std.mem.eql(u8, line[0..eq], key)) result = line[eq + 1 ..];
    }
    return result;
}

pub fn count(bytes: []const u8) usize {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, bytes, '\n');
    while (it.next()) |line| {
        if (std.mem.indexOfScalar(u8, line, '=') != null) n += 1;
    }
    return n;
}

/// Go's strconv.Atoi semantics (optional sign, decimal digits).
pub fn atoi(s: ?[]const u8) ?i64 {
    const v = s orelse return null;
    return std.fmt.parseInt(i64, v, 10) catch null;
}

test "stringmap" {
    const m = "v=2\nclient=anytls/0.0.1\npadding-md5=abc\nbad\nv=3";
    try std.testing.expectEqualStrings("3", get(m, "v").?);
    try std.testing.expectEqualStrings("anytls/0.0.1", get(m, "client").?);
    try std.testing.expect(get(m, "nope") == null);
    try std.testing.expectEqual(@as(usize, 4), count(m));
}
