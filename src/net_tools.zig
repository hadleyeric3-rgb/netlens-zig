//! Lookup / WHOIS / traceroute / TCP connect scanner (nmap-style, banner grabbing).
const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;
const dissect = @import("dissect.zig");
const dnsc = @import("dnsclient.zig");
const suspect = @import("suspect.zig");

// ------------------------------------------------------------------ lookup / whois

pub fn enrich(alloc: Allocator, a: dissect.Addr, w: anytype) !void {
    try w.writeAll("reverse DNS:\n");
    if (!(dnsc.ptr(alloc, a, w) catch false)) try w.writeAll("  (none)\n");
    try w.writeAll("origin (Team Cymru):\n");
    dnsc.cymru(alloc, a, w) catch |e| try w.print("  error: {s}\n", .{@errorName(e)});
}

pub fn lookup(alloc: Allocator, target: []const u8, w: anytype) !void {
    if (dissect.parseAddr(target)) |a| {
        try w.print("== {s} ==\n", .{target});
        try enrich(alloc, a, w);
        return;
    }
    try w.print("== DNS records for {s} ==\n", .{target});
    try dnsc.lookupAll(alloc, target, w);
    var first = true;
    var tmp = std.ArrayList(u8).init(alloc);
    defer tmp.deinit();
    try suspect.domainReasons(target, tmp.writer(), &first, "name");
    if (tmp.items.len > 0) try w.print("heuristics: {s}\n", .{tmp.items});
}

fn whoisQuery(alloc: Allocator, host: []const u8, q: []const u8) ![]u8 {
    const s = try std.net.tcpConnectToHost(alloc, host, 43);
    defer s.close();
    try s.writeAll(q);
    try s.writeAll("\r\n");
    return s.reader().readAllAlloc(alloc, 1 << 20);
}

fn referral(text: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |ln| {
        if (std.ascii.startsWithIgnoreCase(ln, "refer:") or std.ascii.startsWithIgnoreCase(ln, "whois:")) {
            const v = std.mem.trim(u8, ln[6..], " \r\t");
            if (v.len > 0) return v;
        }
    }
    return null;
}

pub fn whois(alloc: Allocator, q: []const u8, w: anytype) !void {
    const t1 = try whoisQuery(alloc, "whois.iana.org", q);
    defer alloc.free(t1);
    if (referral(t1)) |host| {
        if (whoisQuery(alloc, host, q) catch null) |t2| {
            defer alloc.free(t2);
            try w.writeAll(t2[0..@min(t2.len, 6000)]);
            return;
        }
    }
    try w.writeAll(t1[0..@min(t1.len, 6000)]);
}

// ------------------------------------------------------------------ traceroute (raw ICMP, needs root)

pub fn trace(w: anytype, dst: dissect.Addr, max_hops: u8) !void {
    if (dst.v6) {
        try w.writeAll("IPv6 traceroute not supported\n");
        return;
    }
    const icmp = posix.socket(posix.AF.INET, posix.SOCK.RAW, posix.IPPROTO.ICMP) catch |e| {
        try w.print("raw ICMP socket failed ({s}) - run as root\n", .{@errorName(e)});
        return;
    };
    defer posix.close(icmp);
    const udp = try posix.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer posix.close(udp);
    var buf: [1500]u8 = undefined;
    var pfd = [_]posix.pollfd{.{ .fd = icmp, .events = posix.POLL.IN, .revents = 0 }};

    var ttl: u8 = 1;
    while (ttl <= max_hops) : (ttl += 1) {
        const t: c_int = ttl;
        try posix.setsockopt(udp, 0, 2, std.mem.asBytes(&t)); // IPPROTO_IP, IP_TTL
        const to = std.net.Address.initIp4(dst.b[0..4].*, 33434 + @as(u16, ttl));
        const start = std.time.milliTimestamp();
        _ = posix.sendto(udp, "netlens", 0, &to.any, to.getOsSockLen()) catch {};
        var answered = false;
        var reached = false;
        while (true) {
            const left = 1500 - (std.time.milliTimestamp() - start);
            if (left <= 0) break;
            pfd[0].revents = 0;
            const ready = posix.poll(&pfd, @intCast(left)) catch break;
            if (ready == 0) break;
            const n = posix.recvfrom(icmp, &buf, 0, null, null) catch break;
            if (n < 28) continue;
            const ihl = @as(usize, buf[0] & 15) * 4;
            if (n < ihl + 8) continue;
            const typ = buf[ihl];
            if (typ == 11 or typ == 3) {
                const rtt = std.time.milliTimestamp() - start;
                try w.print("{d: >2}  {d}.{d}.{d}.{d}  {d} ms\n", .{ ttl, buf[12], buf[13], buf[14], buf[15], rtt });
                answered = true;
                reached = typ == 3;
                break;
            }
        }
        if (!answered) try w.print("{d: >2}  *\n", .{ttl});
        if (reached) return;
    }
}

// ------------------------------------------------------------------ scanner

pub const default_ports = [_]u16{
    21,   22,   23,   25,   53,   80,   110,  111,   135,  139,   143,   443,   445,   465,
    587,  993,  995,  1080, 1337, 1433, 1521, 2222,  3306, 3389,  4444,  5432,  5555,  5900,
    6379, 6667, 8000, 8080, 8443, 9001, 9200, 12345, 27017, 31337,
};

pub fn parsePorts(alloc: Allocator, spec: []const u8) ![]u16 {
    var list = std.ArrayList(u16).init(alloc);
    errdefer list.deinit();
    var it = std.mem.tokenizeScalar(u8, spec, ',');
    while (it.next()) |part| {
        if (std.mem.indexOfScalar(u8, part, '-')) |d| {
            const a = try std.fmt.parseInt(u16, part[0..d], 10);
            const b = try std.fmt.parseInt(u16, part[d + 1 ..], 10);
            var p: u32 = a;
            while (p <= b) : (p += 1) try list.append(@intCast(p));
        } else {
            try list.append(try std.fmt.parseInt(u16, part, 10));
        }
    }
    return list.toOwnedSlice();
}

const Res = struct { port: u16, banner: [80]u8 = undefined, blen: u8 = 0 };

const Ctx = struct {
    addr: std.net.Address,
    ports: []const u16,
    timeout: i32,
    next: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    mutex: std.Thread.Mutex = .{},
    results: std.ArrayList(Res),
};

fn waitFd(fd: posix.fd_t, events: i16, timeout_ms: i32) bool {
    var pfd = [_]posix.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    const n = posix.poll(&pfd, timeout_ms) catch return false;
    return n > 0 and (pfd[0].revents & events) != 0;
}

fn isHttpPort(p: u16) bool {
    return p == 80 or p == 8000 or p == 8080 or p == 9200;
}

fn scanPort(ctx: *Ctx, port: u16) void {
    var addr = ctx.addr;
    addr.setPort(port);
    const sock = posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0) catch return;
    defer posix.close(sock);
    posix.connect(sock, &addr.any, addr.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock => {},
        else => return,
    };
    if (!waitFd(sock, posix.POLL.OUT, ctx.timeout)) return;
    posix.getsockoptError(sock) catch return;

    var r = Res{ .port = port };
    var buf: [256]u8 = undefined;
    var got = waitFd(sock, posix.POLL.IN, 300);
    if (!got and isHttpPort(port)) {
        _ = posix.write(sock, "HEAD / HTTP/1.0\r\nUser-Agent: netlens\r\n\r\n") catch {};
        got = waitFd(sock, posix.POLL.IN, 700);
    }
    if (got) {
        const n = posix.read(sock, &buf) catch 0;
        var end: usize = 0;
        while (end < n and end < r.banner.len and buf[end] != '\n' and buf[end] != '\r') : (end += 1) {
            r.banner[end] = if (buf[end] < 32 or buf[end] > 126) '.' else buf[end];
        }
        r.blen = @intCast(end);
    }
    ctx.mutex.lock();
    defer ctx.mutex.unlock();
    ctx.results.append(r) catch {};
}

fn worker(ctx: *Ctx) void {
    while (true) {
        const i = ctx.next.fetchAdd(1, .monotonic);
        if (i >= ctx.ports.len) return;
        scanPort(ctx, ctx.ports[i]);
    }
}

fn resLess(_: void, a: Res, b: Res) bool {
    return a.port < b.port;
}

pub fn scan(alloc: Allocator, host: []const u8, ports: []const u16, timeout_ms: i32, threads: usize, w: anytype) !void {
    const list = std.net.getAddressList(alloc, host, 0) catch |e| {
        try w.print("cannot resolve {s}: {s}\n", .{ host, @errorName(e) });
        return;
    };
    defer list.deinit();
    if (list.addrs.len == 0) {
        try w.print("cannot resolve {s}\n", .{host});
        return;
    }
    var chosen = list.addrs[0];
    for (list.addrs) |a| {
        if (a.any.family == posix.AF.INET) {
            chosen = a;
            break;
        }
    }
    try w.print("target {s}\n", .{host});
    for (list.addrs) |a| try w.print("  resolves to {}\n", .{a});
    try w.print("scanning {d} ports (timeout {d}ms, up to {d} threads) on {}\n\n", .{ ports.len, timeout_ms, threads, chosen });

    var ctx = Ctx{ .addr = chosen, .ports = ports, .timeout = timeout_ms, .results = std.ArrayList(Res).init(alloc) };
    defer ctx.results.deinit();
    const n = @max(1, @min(threads, ports.len));
    const hs = try alloc.alloc(std.Thread, n);
    defer alloc.free(hs);
    var spawned: usize = 0;
    for (hs) |*h| {
        h.* = std.Thread.spawn(.{}, worker, .{&ctx}) catch break;
        spawned += 1;
    }
    for (hs[0..spawned]) |h| h.join();

    std.mem.sort(Res, ctx.results.items, {}, resLess);
    var flagged: usize = 0;
    for (ctx.results.items) |r| {
        const name = dissect.portApp(r.port) orelse "unknown";
        try w.print("{d: >5}/tcp open  {s: <10}", .{ r.port, name });
        if (suspect.badPort(r.port)) |why| {
            try w.print(" [SUSPICIOUS: {s}]", .{why});
            flagged += 1;
        }
        if (r.blen > 0) try w.print("  | {s}", .{r.banner[0..r.blen]});
        try w.writeByte('\n');
    }
    try w.print("\n{d} open, {d} flagged\n", .{ ctx.results.items.len, flagged });
}
