//! Self-signed server certificate generation (counterpart of util/mkcert.go).
//! Go generates an RSA-2048 key; here we generate ECDSA P-256 (pure Zig std),
//! which every TLS 1.3 client accepts. Output is PEM (cert + SEC1 key) so it
//! can be fed to tls.config.CertKeyPair.fromSlice.
const std = @import("std");
const rt = @import("rt.zig");
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const Der = struct {
    list: std.ArrayList(u8) = .empty,

    fn deinit(d: *Der) void {
        d.list.deinit(rt.gpa);
    }

    fn tlv(d: *Der, tag: u8, content: []const u8) !void {
        try d.list.append(rt.gpa, tag);
        const n = content.len;
        if (n < 0x80) {
            try d.list.append(rt.gpa, @intCast(n));
        } else if (n <= 0xff) {
            try d.list.appendSlice(rt.gpa, &.{ 0x81, @intCast(n) });
        } else {
            try d.list.appendSlice(rt.gpa, &.{ 0x82, @intCast(n >> 8), @intCast(n & 0xff) });
        }
        try d.list.appendSlice(rt.gpa, content);
    }

    fn raw(d: *Der, bytes: []const u8) !void {
        try d.list.appendSlice(rt.gpa, bytes);
    }
};

fn wrap(tag: u8, content: []const u8) ![]u8 {
    var d: Der = .{};
    errdefer d.deinit();
    try d.tlv(tag, content);
    return d.list.toOwnedSlice(rt.gpa);
}

// OIDs (DER-encoded content bytes)
const oid_ecdsa_sha256 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 }; // 1.2.840.10045.4.3.2
const oid_ec_public_key = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 }; // 1.2.840.10045.2.1
const oid_prime256v1 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 }; // 1.2.840.10045.3.1.7
const oid_common_name = [_]u8{ 0x55, 0x04, 0x03 }; // 2.5.4.3
const oid_key_usage = [_]u8{ 0x55, 0x1d, 0x0f }; // 2.5.29.15
const oid_ext_key_usage = [_]u8{ 0x55, 0x1d, 0x25 }; // 2.5.29.37
const oid_server_auth = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 }; // 1.3.6.1.5.5.7.3.1
const oid_basic_constraints = [_]u8{ 0x55, 0x1d, 0x13 }; // 2.5.29.19

fn utcTime(buf: *[13]u8, secs: i64) []const u8 {
    const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(secs) };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
        yd.year % 100,           md.month.numeric(),       md.day_index + 1,
        ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
    }) catch unreachable;
}

pub const Pem = struct {
    cert_pem: []u8,
    key_pem: []u8,

    pub fn deinit(p: *Pem) void {
        rt.gpa.free(p.cert_pem);
        rt.gpa.free(p.key_pem);
    }
};

fn pemEncode(label: []const u8, der: []const u8) ![]u8 {
    const enc = std.base64.standard.Encoder;
    const b64 = try rt.gpa.alloc(u8, enc.calcSize(der.len));
    defer rt.gpa.free(b64);
    _ = enc.encode(b64, der);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(rt.gpa);
    try out.print(rt.gpa, "-----BEGIN {s}-----\n", .{label});
    var i: usize = 0;
    while (i < b64.len) : (i += 64) {
        try out.appendSlice(rt.gpa, b64[i..@min(i + 64, b64.len)]);
        try out.append(rt.gpa, '\n');
    }
    try out.print(rt.gpa, "-----END {s}-----\n", .{label});
    return out.toOwnedSlice(rt.gpa);
}

/// Generate a self-signed ECDSA P-256 certificate valid from now-1h to now+1y.
pub fn generate(common_name: []const u8) !Pem {
    const kp = Ecdsa.KeyPair.generate(rt.io);
    const pub_sec1 = kp.public_key.toUncompressedSec1();
    const now = std.Io.Clock.real.now(rt.io).toSeconds();

    // AlgorithmIdentifier ecdsa-with-SHA256
    var alg: Der = .{};
    defer alg.deinit();
    {
        const oid = try wrap(0x06, &oid_ecdsa_sha256);
        defer rt.gpa.free(oid);
        try alg.tlv(0x30, oid);
    }

    // Name: CN=common_name
    var name: Der = .{};
    defer name.deinit();
    {
        var atv: Der = .{};
        defer atv.deinit();
        try atv.tlv(0x06, &oid_common_name);
        try atv.tlv(0x0c, common_name); // UTF8String
        const seq = try wrap(0x30, atv.list.items);
        defer rt.gpa.free(seq);
        const set = try wrap(0x31, seq);
        defer rt.gpa.free(set);
        try name.tlv(0x30, set);
    }

    var tbs_body: Der = .{};
    defer tbs_body.deinit();
    // version [0] EXPLICIT v3
    try tbs_body.raw(&.{ 0xa0, 0x03, 0x02, 0x01, 0x02 });
    // serial: 16 random bytes, positive
    var serial: [16]u8 = undefined;
    rt.randomBytes(&serial);
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    try tbs_body.tlv(0x02, &serial);
    try tbs_body.raw(alg.list.items);
    try tbs_body.raw(name.list.items); // issuer
    {
        var t1: [13]u8 = undefined;
        var t2: [13]u8 = undefined;
        var v: Der = .{};
        defer v.deinit();
        try v.tlv(0x17, utcTime(&t1, now - 3600));
        try v.tlv(0x17, utcTime(&t2, now + 365 * 24 * 3600));
        try tbs_body.tlv(0x30, v.list.items);
    }
    try tbs_body.raw(name.list.items); // subject
    {
        // SubjectPublicKeyInfo
        var algs: Der = .{};
        defer algs.deinit();
        try algs.tlv(0x06, &oid_ec_public_key);
        try algs.tlv(0x06, &oid_prime256v1);
        var spki: Der = .{};
        defer spki.deinit();
        try spki.tlv(0x30, algs.list.items);
        var bits: [66]u8 = undefined;
        bits[0] = 0;
        @memcpy(bits[1..], &pub_sec1);
        try spki.tlv(0x03, &bits);
        try tbs_body.tlv(0x30, spki.list.items);
    }
    {
        // extensions [3]: keyUsage(digitalSignature, critical), extKeyUsage(serverAuth), basicConstraints(CA:false)
        var exts: Der = .{};
        defer exts.deinit();
        {
            var e: Der = .{};
            defer e.deinit();
            try e.tlv(0x06, &oid_key_usage);
            try e.tlv(0x01, &.{0xff});
            try e.tlv(0x04, &.{ 0x03, 0x02, 0x07, 0x80 }); // BIT STRING digitalSignature
            try exts.tlv(0x30, e.list.items);
        }
        {
            var e: Der = .{};
            defer e.deinit();
            try e.tlv(0x06, &oid_ext_key_usage);
            const inner_oid = try wrap(0x06, &oid_server_auth);
            defer rt.gpa.free(inner_oid);
            const inner = try wrap(0x30, inner_oid);
            defer rt.gpa.free(inner);
            try e.tlv(0x04, inner);
            try exts.tlv(0x30, e.list.items);
        }
        {
            var e: Der = .{};
            defer e.deinit();
            try e.tlv(0x06, &oid_basic_constraints);
            try e.tlv(0x01, &.{0xff});
            try e.tlv(0x04, &.{ 0x30, 0x00 });
            try exts.tlv(0x30, e.list.items);
        }
        const seq = try wrap(0x30, exts.list.items);
        defer rt.gpa.free(seq);
        try tbs_body.tlv(0xa3, seq);
    }
    const tbs = try wrap(0x30, tbs_body.list.items);
    defer rt.gpa.free(tbs);

    const sig = try kp.sign(tbs, null);
    var sig_der_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
    const sig_der = sig.toDer(&sig_der_buf);

    var cert_body: Der = .{};
    defer cert_body.deinit();
    try cert_body.raw(tbs);
    try cert_body.raw(alg.list.items);
    {
        const bits = try rt.gpa.alloc(u8, sig_der.len + 1);
        defer rt.gpa.free(bits);
        bits[0] = 0;
        @memcpy(bits[1..], sig_der);
        try cert_body.tlv(0x03, bits);
    }
    const cert_der = try wrap(0x30, cert_body.list.items);
    defer rt.gpa.free(cert_der);

    // SEC1 ECPrivateKey
    var key_body: Der = .{};
    defer key_body.deinit();
    try key_body.tlv(0x02, &.{0x01});
    const sk = kp.secret_key.toBytes();
    try key_body.tlv(0x04, &sk);
    {
        const oid = try wrap(0x06, &oid_prime256v1);
        defer rt.gpa.free(oid);
        try key_body.tlv(0xa0, oid);
        var bits: [66]u8 = undefined;
        bits[0] = 0;
        @memcpy(bits[1..], &pub_sec1);
        const bs = try wrap(0x03, &bits);
        defer rt.gpa.free(bs);
        try key_body.tlv(0xa1, bs);
    }
    const key_der = try wrap(0x30, key_body.list.items);
    defer rt.gpa.free(key_der);

    const cert_pem = try pemEncode("CERTIFICATE", cert_der);
    errdefer rt.gpa.free(cert_pem);
    const key_pem = try pemEncode("EC PRIVATE KEY", key_der);
    return .{ .cert_pem = cert_pem, .key_pem = key_pem };
}

test "generated certificate parses" {
    rt.init(std.testing.io, std.testing.allocator);
    var pem = try generate("anytls");
    defer pem.deinit();
    const tls = @import("tls");
    var ckp = try tls.config.CertKeyPair.fromSlice(std.testing.allocator, std.testing.io, pem.cert_pem, pem.key_pem);
    defer ckp.deinit(std.testing.allocator);
    try std.testing.expect(ckp.bundle.map.size == 1);
}
