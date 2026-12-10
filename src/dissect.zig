//! Packet model, Ethernet/IP/TCP/UDP dissection, app identification, flow table + TCP reassembly.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub fn be16(b: []const u8, i: usize) u16 {
    return std.mem.readInt(u16, b[i..][0..2], .big);
}
pub fn be32(b: []const u8, i: usize) u32 {
    return std.mem.readInt(u32, b[i..][0..4], .big);
}

pub const Addr = struct {
    b: [16]u8 = [_]u8{0} ** 16,
    v6: bool = false,

    pub fn from4(x: []const u8) Addr {
        var a = Addr{};
        @memcpy(a.b[0..4], x[0..4]);
        return a;
    }
    pub fn from6(x: []const u8) Addr {
        var a = Addr{ .v6 = true };
        @memcpy(a.b[0..16], x[0..16]);
        return a;
    }
    pub fn isPrivate(a: Addr) bool {
        const x = a.b;
        if (!a.v6) {
            return x[0] == 10 or x[0] == 127 or x[0] == 0 or x[0] >= 224 or
                (x[0] == 172 and x[1] >= 16 and x[1] < 32) or
                (x[0] == 192 and x[1] == 168) or (x[0] == 169 and x[1] == 254);
        }
        return (x[0] == 0xfe and (x[1] & 0xc0) == 0x80) or (x[0] & 0xfe) == 0xfc or x[0] == 0xff or
            std.mem.allEqual(u8, x[0..15], 0);
    }
    pub fn format(a: Addr, comptime fmt: []const u8, options: std.fmt.FormatOptions, w: anytype) !void {
        _ = fmt;
        _ = options;
        if (!a.v6) return w.print("{d}.{d}.{d}.{d}", .{ a.b[0], a.b[1], a.b[2], a.b[3] });
        var i: usize = 0;
        while (i < 16) : (i += 2) {
            if (i > 0) try w.writeByte(':');
            try w.print("{x}", .{std.mem.readInt(u16, a.b[i..][0..2], .big)});
        }
    }
};

pub fn parseAddr(s: []const u8) ?Addr {
    const a = std.net.Address.parseIp(s, 0) catch return null;
    if (a.any.family == std.posix.AF.INET) return Addr.from4(std.mem.asBytes(&a.in.sa.addr));
    return Addr.from6(&a.in6.sa.addr);
}

pub const Pkt = struct {
    ts_ms: i64,
    proto: u8, // 6 tcp, 17 udp, 1 icmp, 58 icmpv6, 255 arp, 0 other
    src: Addr,
    dst: Addr,
    sport: u16 = 0,
    dport: u16 = 0,
    len: u32,
    flags: u8 = 0,
    seq: u32 = 0,
    payload: []const u8 = &[_]u8{},
};

fn l4(ts: i64, len: usize, proto: u8, src: Addr, dst: Addr, d: []const u8) Pkt {
    var p = Pkt{ .ts_ms = ts, .proto = proto, .src = src, .dst = dst, .len = @intCast(len) };
    switch (proto) {
        6 => if (d.len >= 20) {
            const off = @as(usize, d[12] >> 4) * 4;
            if (off >= 20 and off <= d.len) {
                p.sport = be16(d, 0);
                p.dport = be16(d, 2);
                p.seq = be32(d, 4);
                p.flags = d[13];
                p.payload = d[off..];
            }
        },
        17 => if (d.len >= 8) {
            p.sport = be16(d, 0);
            p.dport = be16(d, 2);
            p.payload = d[8..];
        },
        else => {},
    }
    return p;
}

/// Parse an Ethernet frame. Returns null for frames we don't understand.
pub fn parse(ts_ms: i64, f: []const u8) ?Pkt {
    if (f.len < 14) return null;
    var et = be16(f, 12);
    var off: usize = 14;
    if (et == 0x8100 and f.len >= 18) {
        et = be16(f, 16);
        off = 18;
    }
    const ip = f[off..];
    switch (et) {
        0x0806 => {
            if (ip.len < 28) return null;
            return Pkt{ .ts_ms = ts_ms, .proto = 255, .src = Addr.from4(ip[14..18]), .dst = Addr.from4(ip[24..28]), .len = @intCast(f.len) };
        },
        0x0800 => {
            if (ip.len < 20 or (ip[0] >> 4) != 4) return null;
            const ihl = @as(usize, ip[0] & 15) * 4;
            const total: usize = be16(ip, 2);
            const end = if (total >= ihl and total <= ip.len) total else ip.len;
            if (ihl < 20 or ihl > end) return null;
            const frag = be16(ip, 6) & 0x1fff;
            const proto: u8 = if (frag != 0) 0 else ip[9];
            return l4(ts_ms, f.len, proto, Addr.from4(ip[12..16]), Addr.from4(ip[16..20]), ip[ihl..end]);
        },
        0x86dd => {
            if (ip.len < 40 or (ip[0] >> 4) != 6) return null;
            const plen: usize = be16(ip, 4);
            const end = @min(ip.len, 40 + plen);
            return l4(ts_ms, f.len, ip[6], Addr.from6(ip[8..24]), Addr.from6(ip[24..40]), ip[40..end]);
        },
        else => return null,
    }
}

// ---------------------------------------------------------------- inspection

pub const Str = struct {
    buf: [96]u8 = undefined,
    len: u8 = 0,
    pub fn set(s: *Str, v: []const u8) void {
        const n = @min(v.len, s.buf.len);
        @memcpy(s.buf[0..n], v[0..n]);
        s.len = @intCast(n);
    }
    pub fn get(s: *const Str) []const u8 {
        return s.buf[0..s.len];
    }
};

const http_methods = [_][]const u8{ "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT " };

fn isHttpReq(pl: []const u8) bool {
    for (http_methods) |m| {
        if (std.mem.startsWith(u8, pl, m)) return true;
    }
    return false;
}

pub fn portApp(port: u16) ?[]const u8 {
    return switch (port) {
        20 => "ftp-data",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25, 587 => "smtp",
        53 => "dns",
        67, 68 => "dhcp",
        80, 8080 => "http",
        110 => "pop3",
        123 => "ntp",
        143 => "imap",
        161 => "snmp",
        443, 8443 => "https",
        445 => "smb",
        465 => "smtps",
        993 => "imaps",
        995 => "pop3s",
        1900 => "ssdp",
        3306 => "mysql",
        3389 => "rdp",
        5353 => "mdns",
        5432 => "postgres",
        6379 => "redis",
        else => null,
    };
}

pub fn tlsSni(d: []const u8) ?[]const u8 {
    if (d.len < 44 or d[0] != 0x16 or d[5] != 0x01) return null;
    var pos: usize = 43;
    pos += 1 + @as(usize, d[pos]);
    if (pos + 2 > d.len) return null;
    pos += 2 + @as(usize, be16(d, pos));
    if (pos + 1 > d.len) return null;
    pos += 1 + @as(usize, d[pos]);
    if (pos + 2 > d.len) return null;
    const end = @min(d.len, pos + 2 + @as(usize, be16(d, pos)));
    pos += 2;
    while (pos + 4 <= end) {
        const et = be16(d, pos);
        const el: usize = be16(d, pos + 2);
        pos += 4;
        if (et == 0) {
            if (pos + 5 > d.len) return null;
            const nl: usize = be16(d, pos + 3);
            if (pos + 5 + nl > d.len) return null;
            return d[pos + 5 .. pos + 5 + nl];
        }
        pos += el;
    }
    return null;
}

fn dnsQuestion(pl: []const u8, out: *Str) void {
    var pos: usize = 12;
    var tmp: [96]u8 = undefined;
    var n: usize = 0;
    while (pos < pl.len) {
        const l = pl[pos];
        if (l == 0 or l >= 64) break;
        pos += 1;
        if (pos + l > pl.len) return;
        if (n > 0 and n < tmp.len) {
            tmp[n] = '.';
            n += 1;
        }
        const take = @min(@as(usize, l), tmp.len - n);
        @memcpy(tmp[n..][0..take], pl[pos..][0..take]);
        n += take;
        pos += l;
    }
    out.set(tmp[0..n]);
}

fn parseHttp(pl: []const u8, f: *Flow) void {
    var it = std.mem.splitSequence(u8, pl, "\r\n");
    const first = it.next() orelse return;
    if (f.http.len == 0) f.http.set(first);
    while (it.next()) |line| {
        if (line.len == 0) break;
        if (std.ascii.startsWithIgnoreCase(line, "host:")) f.host.set(std.mem.trim(u8, line[5..], " "));
    }
}

fn inspect(p: Pkt, f: *Flow) void {
    const pl = p.payload;
    var app: []const u8 = "";
    var conf = false;
    if (p.proto == 6 and pl.len > 0) {
        if (std.mem.startsWith(u8, pl, "SSH-")) {
            app = "ssh";
            conf = true;
            f.banner.set(pl[0 .. std.mem.indexOfAny(u8, pl, "\r\n") orelse pl.len]);
        } else if (isHttpReq(pl) or std.mem.startsWith(u8, pl, "HTTP/1.")) {
            app = "http";
            conf = true;
            if (isHttpReq(pl)) parseHttp(pl, f);
        } else if (pl.len > 5 and pl[1] == 3 and pl[2] <= 4 and
            (pl[0] == 0x16 or pl[0] == 0x17 or pl[0] == 0x14 or pl[0] == 0x15))
        {
            app = "tls";
            conf = true;
            if (tlsSni(pl)) |s| f.sni.set(s);
        }
    }
    const dns_port = p.sport == 53 or p.dport == 53 or p.sport == 5353 or p.dport == 5353;
    if (!conf and p.proto == 17 and pl.len >= 13 and dns_port) {
        app = if (p.sport == 5353 or p.dport == 5353) "mdns" else "dns";
        conf = true;
        dnsQuestion(pl, &f.dnsq);
    }
    if (!conf) {
        if (p.proto == 17 and (p.sport == 443 or p.dport == 443)) {
            app = "quic";
        } else if (portApp(p.dport)) |a| {
            app = a;
        } else if (portApp(p.sport)) |a| {
            app = a;
        } else {
            app = switch (p.proto) {
                6 => "tcp",
                17 => "udp",
                1, 58 => "icmp",
                255 => "arp",
                else => "ip",
            };
        }
    }
    if (conf) {
        f.app = app;
        f.conf = true;
    } else if (!f.conf) {
        f.app = app;
    }
}

// ---------------------------------------------------------------- flows

pub const Seg = struct { seq: u32, data: []u8 };

pub const Flow = struct {
    id: u32,
    proto: u8,
    client: Addr,
    cport: u16,
    server: Addr,
    sport: u16,
    first_ms: i64,
    last_ms: i64,
    packets: u32 = 0,
    bytes: u64 = 0,
    app: []const u8 = "unknown",
    conf: bool = false,
    sni: Str = .{},
    host: Str = .{},
    http: Str = .{},
    dnsq: Str = .{},
    banner: Str = .{},
    segs: [2]std.ArrayListUnmanaged(Seg) = .{ .{}, .{} },
    seg_bytes: usize = 0,

    pub fn label(f: *const Flow) []const u8 {
        if (f.sni.len > 0) return f.sni.get();
        if (f.host.len > 0) return f.host.get();
        if (f.dnsq.len > 0) return f.dnsq.get();
        return "";
    }

    fn deinit(f: *Flow, alloc: Allocator) void {
        for (&f.segs) |*list| {
            for (list.items) |s| alloc.free(s.data);
            list.deinit(alloc);
        }
    }
};

fn segLess(_: void, a: Seg, b: Seg) bool {
    return a.seq < b.seq;
}

const Key = struct { proto: u8, a: Addr, pa: u16, b: Addr, pb: u16 };

fn lessEp(a: Addr, pa: u16, b: Addr, pb: u16) bool {
    const c = std.mem.order(u8, &a.b, &b.b);
    if (c != .eq) return c == .lt;
    return pa < pb;
}

fn makeKey(p: Pkt) Key {
    if (lessEp(p.dst, p.dport, p.src, p.sport)) {
        return .{ .proto = p.proto, .a = p.dst, .pa = p.dport, .b = p.src, .pb = p.sport };
    }
    return .{ .proto = p.proto, .a = p.src, .pa = p.sport, .b = p.dst, .pb = p.dport };
}

fn clientIsSrc(p: Pkt) bool {
    if (p.proto == 6 and (p.flags & 0x02) != 0) return (p.flags & 0x10) == 0;
    if (p.sport < 1024 and p.dport >= 1024) return false;
    return true;
}

pub const Table = struct {
    alloc: Allocator,
    mutex: std.Thread.Mutex = .{},
    map: std.AutoHashMap(Key, *Flow),
    list: std.ArrayListUnmanaged(*Flow) = .{},
    next_id: u32 = 1,
    packets: u64 = 0,

    pub fn init(alloc: Allocator) Table {
        return .{ .alloc = alloc, .map = std.AutoHashMap(Key, *Flow).init(alloc) };
    }

    pub fn clear(self: *Table) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.list.items) |f| {
            f.deinit(self.alloc);
            self.alloc.destroy(f);
        }
        self.list.clearRetainingCapacity();
        self.map.clearRetainingCapacity();
        self.next_id = 1;
        self.packets = 0;
    }

    pub fn add(self: *Table, p: Pkt) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.packets += 1;
        const key = makeKey(p);
        const gop = self.map.getOrPut(key) catch return;
        if (!gop.found_existing) {
            const nf = self.alloc.create(Flow) catch {
                _ = self.map.remove(key);
                return;
            };
            const cs = clientIsSrc(p);
            nf.* = .{
                .id = self.next_id,
                .proto = p.proto,
                .client = if (cs) p.src else p.dst,
                .cport = if (cs) p.sport else p.dport,
                .server = if (cs) p.dst else p.src,
                .sport = if (cs) p.dport else p.sport,
                .first_ms = p.ts_ms,
                .last_ms = p.ts_ms,
            };
            self.next_id += 1;
            gop.value_ptr.* = nf;
            self.list.append(self.alloc, nf) catch {};
        }
        const f = gop.value_ptr.*;
        f.last_ms = p.ts_ms;
        f.packets += 1;
        f.bytes += p.len;
        inspect(p, f);

        if (p.proto == 6 and p.payload.len > 0 and f.seg_bytes < 4 * 1024 * 1024) {
            const d: usize = if (p.sport == f.cport and std.meta.eql(p.src, f.client)) 0 else 1;
            const items = f.segs[d].items;
            const from = if (items.len > 16) items.len - 16 else 0;
            for (items[from..]) |s| {
                if (s.seq == p.seq) return; // retransmission
            }
            const copy = self.alloc.dupe(u8, p.payload) catch return;
            f.segs[d].append(self.alloc, .{ .seq = p.seq, .data = copy }) catch {
                self.alloc.free(copy);
                return;
            };
            f.seg_bytes += copy.len;
        }
    }

    pub fn find(self: *Table, id: u32) ?*Flow {
        for (self.list.items) |f| {
            if (f.id == id) return f;
        }
        return null;
    }

    /// Best-effort reassembled byte streams [client->server, server->client]. Caller frees both.
    pub fn flowStreams(self: *Table, alloc: Allocator, id: u32) ![2][]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const f = self.find(id) orelse return error.NoSuchFlow;
        var res: [2][]u8 = undefined;
        var made: usize = 0;
        errdefer for (res[0..made]) |r| alloc.free(r);
        for (0..2) |d| {
            const items = f.segs[d].items;
            std.mem.sort(Seg, items, {}, segLess);
            var out = std.ArrayList(u8).init(alloc);
            errdefer out.deinit();
            var have = false;
            var nxt: u32 = 0;
            for (items) |s| {
                const end = s.seq +% @as(u32, @intCast(s.data.len));
                if (!have or s.seq >= nxt) {
                    try out.appendSlice(s.data);
                    nxt = end;
                    have = true;
                } else {
                    const skip: usize = nxt - s.seq;
                    if (skip < s.data.len) {
                        try out.appendSlice(s.data[skip..]);
                        nxt = end;
                    }
                }
            }
            res[d] = try out.toOwnedSlice();
            made += 1;
        }
        return res;
    }
};

// ---------------------------------------------------------------- tests

fn testHello(buf: []u8, sni: []const u8) usize {
    // record(5) + hs hdr(4) + ver(2) + random(32) + sid(1) + ciphers(4) + comp(2) + exts
    var n: usize = 0;
    @memset(buf[0..64], 0);
    buf[0] = 0x16;
    buf[1] = 3;
    buf[2] = 1;
    buf[5] = 1;
    n = 43;
    buf[n] = 0; // session id len
    n += 1;
    std.mem.writeInt(u16, buf[n..][0..2], 2, .big);
    n += 2 + 2;
    buf[n] = 1;
    buf[n + 1] = 0;
    n += 2;
    const sl = sni.len;
    const ext_len = 4 + 5 + sl;
    std.mem.writeInt(u16, buf[n..][0..2], @intCast(ext_len), .big);
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 0, .big);
    std.mem.writeInt(u16, buf[n + 2 ..][0..2], @intCast(5 + sl), .big);
    std.mem.writeInt(u16, buf[n + 4 ..][0..2], @intCast(3 + sl), .big);
    buf[n + 6] = 0;
    std.mem.writeInt(u16, buf[n + 7 ..][0..2], @intCast(sl), .big);
    @memcpy(buf[n + 9 ..][0..sl], sni);
    n += 9 + sl;
    return n;
}

test "tls sni" {
    var buf: [256]u8 = undefined;
    const n = testHello(&buf, "example.com");
    try std.testing.expectEqualStrings("example.com", tlsSni(buf[0..n]).?);
}

test "flow table groups both directions" {
    var t = Table.init(std.testing.allocator);
    defer t.map.deinit();
    defer t.list.deinit(t.alloc);
    defer t.clear();
    const a = Addr.from4(&[_]u8{ 10, 0, 0, 5 });
    const b = Addr.from4(&[_]u8{ 93, 184, 216, 34 });
    t.add(.{ .ts_ms = 1, .proto = 6, .src = a, .dst = b, .sport = 50000, .dport = 80, .len = 60, .flags = 0x02 });
    t.add(.{ .ts_ms = 2, .proto = 6, .src = b, .dst = a, .sport = 80, .dport = 50000, .len = 60, .flags = 0x12 });
    try std.testing.expectEqual(@as(usize, 1), t.list.items.len);
    try std.testing.expectEqual(@as(u32, 2), t.list.items[0].packets);
    try std.testing.expectEqual(@as(u16, 80), t.list.items[0].sport);
}
