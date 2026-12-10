//! Heuristics for flagging suspicious flows/domains. Heuristics only: expect false positives.
const std = @import("std");
const dissect = @import("dissect.zig");

pub fn badPort(port: u16) ?[]const u8 {
    return switch (port) {
        23 => "telnet (cleartext)",
        1080 => "SOCKS proxy",
        1337 => "common backdoor",
        3389 => "RDP exposed",
        4444 => "metasploit default",
        5555 => "adb/backdoor",
        5900 => "VNC",
        6379 => "redis exposed",
        6667 => "IRC (botnet C2)",
        9001 => "tor OR port",
        9200 => "elasticsearch exposed",
        12345 => "NetBus",
        27017 => "mongodb exposed",
        31337 => "Back Orifice",
        else => null,
    };
}

const bad_tlds = [_][]const u8{ "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "work", "support" };

fn put(w: anytype, first: *bool, comptime fmt: []const u8, args: anytype) !void {
    if (!first.*) try w.writeAll("; ");
    first.* = false;
    try w.print(fmt, args);
}

pub fn entropy(s: []const u8) f64 {
    if (s.len == 0) return 0;
    var counts = [_]u32{0} ** 256;
    for (s) |c| counts[c] += 1;
    const n: f64 = @floatFromInt(s.len);
    var h: f64 = 0;
    for (counts) |c| {
        if (c == 0) continue;
        const p = @as(f64, @floatFromInt(c)) / n;
        h -= p * std.math.log2(p);
    }
    return h;
}

pub fn domainReasons(name_in: []const u8, w: anytype, first: *bool, tag: []const u8) !void {
    const name = std.mem.trimRight(u8, name_in, ".");
    var longest: []const u8 = "";
    var last: []const u8 = "";
    var nlabels: usize = 0;
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |l| {
        nlabels += 1;
        last = l;
        if (l.len > longest.len) longest = l;
        if (std.mem.startsWith(u8, l, "xn--")) try put(w, first, "{s}: punycode label (possible homoglyph)", .{tag});
    }
    if (nlabels < 2) return;
    if (longest.len >= 12 and entropy(longest) > 3.5)
        try put(w, first, "{s}: high-entropy label '{s}' (DGA-like)", .{ tag, longest });
    var digits: usize = 0;
    for (longest) |c| {
        if (c >= '0' and c <= '9') digits += 1;
    }
    if (longest.len >= 10 and digits * 10 > longest.len * 4) try put(w, first, "{s}: digit-heavy label", .{tag});
    for (bad_tlds) |t| {
        if (std.mem.eql(u8, last, t)) try put(w, first, "{s}: TLD .{s} often abused", .{ tag, t });
    }
    if (name.len > 60) try put(w, first, "{s}: very long name", .{tag});
    if (nlabels > 6) try put(w, first, "{s}: deeply nested subdomains (tunnelling?)", .{tag});
}

fn isIpLiteral(s: []const u8) bool {
    const h = if (std.mem.indexOfScalar(u8, s, ':')) |i| s[0..i] else s;
    return dissect.parseAddr(h) != null;
}

/// Writes "; "-separated reasons (nothing if the flow looks unremarkable).
pub fn reasons(f: *const dissect.Flow, w: anytype) !void {
    var first = true;
    if (badPort(f.sport)) |r| try put(w, &first, "port {d}: {s}", .{ f.sport, r });
    if (std.mem.eql(u8, f.app, "telnet") or std.mem.eql(u8, f.app, "ftp"))
        try put(w, &first, "cleartext protocol: {s}", .{f.app});
    if (std.mem.eql(u8, f.app, "tls") and f.sni.len == 0 and f.sport == 443)
        try put(w, &first, "TLS on 443 without SNI", .{});
    if (f.host.len > 0 and isIpLiteral(f.host.get())) try put(w, &first, "HTTP Host is a raw IP", .{});
    if (f.sni.len > 0) try domainReasons(f.sni.get(), w, &first, "SNI");
    if (f.host.len > 0) try domainReasons(f.host.get(), w, &first, "Host");
    if (f.dnsq.len > 0) try domainReasons(f.dnsq.get(), w, &first, "DNS");
}

test "domain heuristics" {
    var buf = std.ArrayList(u8).init(std.testing.allocator);
    defer buf.deinit();
    var first = true;
    try domainReasons("xk3j9d8fh2ls0qpa7z.top", buf.writer(), &first, "t");
    try std.testing.expect(buf.items.len > 0);
    buf.clearRetainingCapacity();
    first = true;
    try domainReasons("www.example.com", buf.writer(), &first, "t");
    try std.testing.expectEqual(@as(usize, 0), buf.items.len);
}
