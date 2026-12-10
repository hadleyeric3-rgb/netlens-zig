//! Minimal DNS client over UDP: record lookups, reverse (PTR) lookups, Team Cymru ASN origin lookups.
const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;
const dissect = @import("dissect.zig");
const be16 = dissect.be16;

fn resolverAddr() std.net.Address {
    const pa = std.heap.page_allocator;
    if (std.fs.cwd().readFileAlloc(pa, "/etc/resolv.conf", 16384)) |data| {
        defer pa.free(data);
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |ln| {
            if (std.mem.startsWith(u8, ln, "nameserver ")) {
                const ip = std.mem.trim(u8, ln[11..], " \r\t");
                if (std.net.Address.parseIp4(ip, 53)) |a| return a else |_| {}
            }
        }
    } else |_| {}
    return std.net.Address.parseIp4("1.1.1.1", 53) catch unreachable;
}

pub fn typeName(t: u16) []const u8 {
    return switch (t) {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        257 => "CAA",
        else => "?",
    };
}

/// Send one query, return the raw response (caller frees).
pub fn query(alloc: Allocator, name: []const u8, qtype: u16) ![]u8 {
    var pkt: [300]u8 = undefined;
    std.mem.writeInt(u16, pkt[0..2], 0x4e4c, .big);
    std.mem.writeInt(u16, pkt[2..4], 0x0100, .big);
    std.mem.writeInt(u16, pkt[4..6], 1, .big);
    @memset(pkt[6..12], 0);
    var n: usize = 12;
    var it = std.mem.splitScalar(u8, std.mem.trimRight(u8, name, "."), '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63 or n + label.len + 6 > pkt.len) return error.BadName;
        pkt[n] = @intCast(label.len);
        n += 1;
        @memcpy(pkt[n..][0..label.len], label);
        n += label.len;
    }
    pkt[n] = 0;
    n += 1;
    std.mem.writeInt(u16, pkt[n..][0..2], qtype, .big);
    std.mem.writeInt(u16, pkt[n + 2 ..][0..2], 1, .big);
    n += 4;

    const dst = resolverAddr();
    const sock = try posix.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer posix.close(sock);
    _ = try posix.sendto(sock, pkt[0..n], 0, &dst.any, dst.getOsSockLen());
    var pfd = [_]posix.pollfd{.{ .fd = sock, .events = posix.POLL.IN, .revents = 0 }};
    if ((try posix.poll(&pfd, 3000)) == 0) return error.Timeout;
    const buf = try alloc.alloc(u8, 4096);
    errdefer alloc.free(buf);
    const got = try posix.recvfrom(sock, buf, 0, null, null);
    return alloc.realloc(buf, got);
}

fn readName(msg: []const u8, start: usize, w: anytype) !usize {
    var pos = start;
    var end: ?usize = null;
    var jumps: u8 = 0;
    var wrote = false;
    while (true) {
        if (pos >= msg.len) return error.Malformed;
        const l = msg[pos];
        if (l == 0) {
            pos += 1;
            break;
        }
        if ((l & 0xc0) == 0xc0) {
            if (pos + 1 >= msg.len) return error.Malformed;
            if (end == null) end = pos + 2;
            pos = (@as(usize, l & 0x3f) << 8) | msg[pos + 1];
            jumps += 1;
            if (jumps > 16) return error.Malformed;
            continue;
        }
        pos += 1;
        if (pos + l > msg.len) return error.Malformed;
        if (wrote) try w.writeByte('.');
        try w.writeAll(msg[pos .. pos + l]);
        wrote = true;
        pos += l;
    }
    if (!wrote) try w.writeByte('.');
    return end orelse pos;
}

fn skipName(msg: []const u8, start: usize) !usize {
    return readName(msg, start, std.io.null_writer);
}

const Rr = struct { typ: u16, off: usize, len: usize };

const Walker = struct {
    msg: []const u8,
    pos: usize,
    left: usize,

    fn init(msg: []const u8) !Walker {
        if (msg.len < 12) return error.Malformed;
        var pos: usize = 12;
        var i: usize = 0;
        while (i < be16(msg, 4)) : (i += 1) pos = (try skipName(msg, pos)) + 4;
        return .{ .msg = msg, .pos = pos, .left = be16(msg, 6) };
    }

    fn next(self: *Walker) !?Rr {
        if (self.left == 0) return null;
        self.left -= 1;
        var pos = try skipName(self.msg, self.pos);
        if (pos + 10 > self.msg.len) return error.Malformed;
        const typ = be16(self.msg, pos);
        const rdlen: usize = be16(self.msg, pos + 8);
        pos += 10;
        if (pos + rdlen > self.msg.len) return error.Malformed;
        self.pos = pos + rdlen;
        return Rr{ .typ = typ, .off = pos, .len = rdlen };
    }
};

fn fmtRdata(msg: []const u8, rr: Rr, w: anytype) !void {
    const d = msg[rr.off .. rr.off + rr.len];
    switch (rr.typ) {
        1 => if (d.len == 4) try w.print("{d}.{d}.{d}.{d}", .{ d[0], d[1], d[2], d[3] }),
        28 => if (d.len == 16) {
            var i: usize = 0;
            while (i < 16) : (i += 2) {
                if (i > 0) try w.writeByte(':');
                try w.print("{x}", .{std.mem.readInt(u16, d[i..][0..2], .big)});
            }
        },
        2, 5, 12 => _ = try readName(msg, rr.off, w),
        15 => if (d.len > 2) {
            try w.print("{d} ", .{be16(d, 0)});
            _ = try readName(msg, rr.off + 2, w);
        },
        16 => {
            var i: usize = 0;
            while (i < d.len) {
                const l: usize = d[i];
                i += 1;
                if (i + l > d.len) break;
                try w.print("\"{s}\" ", .{d[i .. i + l]});
                i += l;
            }
        },
        6 => {
            var p = try readName(msg, rr.off, w);
            try w.writeByte(' ');
            p = try readName(msg, p, w);
            if (p + 4 <= msg.len) try w.print(" serial={d}", .{dissect.be32(msg, p)});
        },
        else => try w.print("(type {d}, {d} bytes)", .{ rr.typ, rr.len }),
    }
}

/// Print answers of type `only`; returns how many were printed.
pub fn printAnswers(msg: []const u8, w: anytype, only: u16) !usize {
    var wk = try Walker.init(msg);
    var n: usize = 0;
    while (try wk.next()) |rr| {
        if (rr.typ != only) continue;
        try w.print("  {s: <6} ", .{typeName(rr.typ)});
        try fmtRdata(msg, rr, w);
        try w.writeByte('\n');
        n += 1;
    }
    return n;
}

fn firstTxt(alloc: Allocator, name: []const u8) !?[]u8 {
    const resp = try query(alloc, name, 16);
    defer alloc.free(resp);
    var wk = try Walker.init(resp);
    while (try wk.next()) |rr| {
        if (rr.typ != 16) continue;
        var out = std.ArrayList(u8).init(alloc);
        errdefer out.deinit();
        const d = resp[rr.off .. rr.off + rr.len];
        var i: usize = 0;
        while (i < d.len) {
            const l: usize = d[i];
            i += 1;
            if (i + l > d.len) break;
            try out.appendSlice(d[i .. i + l]);
            i += l;
        }
        return try out.toOwnedSlice();
    }
    return null;
}

pub fn lookupAll(alloc: Allocator, name: []const u8, w: anytype) !void {
    const types = [_]u16{ 1, 28, 5, 15, 2, 16, 6, 257 };
    for (types) |t| {
        const resp = query(alloc, name, t) catch |e| {
            try w.print("  {s: <6} error: {s}\n", .{ typeName(t), @errorName(e) });
            continue;
        };
        defer alloc.free(resp);
        _ = printAnswers(resp, w, t) catch {};
    }
}

pub fn reverseName(a: dissect.Addr, w: anytype) !void {
    if (!a.v6) {
        try w.print("{d}.{d}.{d}.{d}.in-addr.arpa", .{ a.b[3], a.b[2], a.b[1], a.b[0] });
        return;
    }
    var i: usize = 16;
    while (i > 0) {
        i -= 1;
        try w.print("{x}.{x}.", .{ a.b[i] & 0xf, a.b[i] >> 4 });
    }
    try w.writeAll("ip6.arpa");
}

/// Reverse DNS. Prints PTR lines; returns false when there is none.
pub fn ptr(alloc: Allocator, a: dissect.Addr, w: anytype) !bool {
    var nm = std.ArrayList(u8).init(alloc);
    defer nm.deinit();
    try reverseName(a, nm.writer());
    const resp = try query(alloc, nm.items, 12);
    defer alloc.free(resp);
    return (try printAnswers(resp, w, 12)) > 0;
}

/// ASN / prefix / country / AS name via Team Cymru's DNS service.
pub fn cymru(alloc: Allocator, a: dissect.Addr, w: anytype) !void {
    var nm = std.ArrayList(u8).init(alloc);
    defer nm.deinit();
    const nw = nm.writer();
    if (!a.v6) {
        try nw.print("{d}.{d}.{d}.{d}.origin.asn.cymru.com", .{ a.b[3], a.b[2], a.b[1], a.b[0] });
    } else {
        var i: usize = 16;
        while (i > 0) {
            i -= 1;
            try nw.print("{x}.{x}.", .{ a.b[i] & 0xf, a.b[i] >> 4 });
        }
        try nw.writeAll("origin6.asn.cymru.com");
    }
    const txt = (try firstTxt(alloc, nm.items)) orelse {
        try w.writeAll("  (no origin data)\n");
        return;
    };
    defer alloc.free(txt);
    try w.print("  origin: {s}\n", .{txt}); // "ASN | prefix | CC | registry | date"
    var asn_end: usize = 0;
    while (asn_end < txt.len and txt[asn_end] >= '0' and txt[asn_end] <= '9') asn_end += 1;
    if (asn_end == 0) return;
    var q2 = std.ArrayList(u8).init(alloc);
    defer q2.deinit();
    try q2.writer().print("AS{s}.asn.cymru.com", .{txt[0..asn_end]});
    if (try firstTxt(alloc, q2.items)) |info| {
        defer alloc.free(info);
        try w.print("  as:     {s}\n", .{info});
    }
}
