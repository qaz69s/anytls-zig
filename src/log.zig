//! Minimal leveled logger (stderr), level from LOG_LEVEL env like logrus.
const std = @import("std");
const rt = @import("rt.zig");

pub const Level = enum(u8) { err = 0, warn = 1, info = 2, debug = 3 };
pub var level: Level = .info;

pub fn setFromEnv(value: ?[]const u8) void {
    const v = value orelse return;
    if (std.ascii.eqlIgnoreCase(v, "debug") or std.ascii.eqlIgnoreCase(v, "trace")) level = .debug
    else if (std.ascii.eqlIgnoreCase(v, "info")) level = .info
    else if (std.ascii.eqlIgnoreCase(v, "warn") or std.ascii.eqlIgnoreCase(v, "warning")) level = .warn
    else if (std.ascii.eqlIgnoreCase(v, "error") or std.ascii.eqlIgnoreCase(v, "fatal") or std.ascii.eqlIgnoreCase(v, "panic")) level = .err;
}

pub fn enabled(comptime lvl: Level) bool {
    return @intFromEnum(lvl) <= @intFromEnum(level);
}

fn emit(comptime lvl: Level, comptime fmt: []const u8, args: anytype) void {
    if (!enabled(lvl)) return;
    const label = switch (lvl) {
        .err => "ERRO",
        .warn => "WARN",
        .info => "INFO",
        .debug => "DEBU",
    };
    const ts = std.Io.Clock.real.now(rt.io);
    const secs: u64 = @intCast(@max(0, ts.toSeconds()));
    const es: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();

    var buf: [512]u8 = undefined;
    const ls = std.debug.lockStderr(&buf);
    defer std.debug.unlockStderr();
    const w = &ls.file_writer.interface;
    w.print("{s}[{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z] ", .{
        label,                    yd.year,                    md.month.numeric(),           md.day_index + 1,
        ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
    }) catch {};
    w.print(fmt ++ "\n", args) catch {};
    w.flush() catch {};
}

pub fn err(comptime fmt: []const u8, args: anytype) void {
    emit(.err, fmt, args);
}
pub fn warn(comptime fmt: []const u8, args: anytype) void {
    emit(.warn, fmt, args);
}
pub fn info(comptime fmt: []const u8, args: anytype) void {
    emit(.info, fmt, args);
}
pub fn debug(comptime fmt: []const u8, args: anytype) void {
    emit(.debug, fmt, args);
}

pub fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    emit(.err, fmt, args);
    std.process.exit(1);
}
