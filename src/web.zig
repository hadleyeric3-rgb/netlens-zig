//! Local web UI + JSON API. Binds to 127.0.0.1 only; every /api call needs the random token printed at startup.
const std = @import("std");
const Allocator = std.mem.Allocator;
const dissect = @import("dissect.zig");
const capture = @import("capture.zig");
const nt = @import("net_tools.zig");
const suspect = @import("suspect.zig");
const tls = @import("tls.zig");

const index_html = @embedFile("index.html");

pub const State = struct {
    alloc: Allocator,
    table: *dissect.Table,
    token: [16]u8,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    capturing: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    cap_thread: ?std.Thread = null,
    ctl: std.Thread.Mutex = .{},
    keylog: ?tls.Keylog = null,
    keylog_path: []const u8 = "",
    err_buf: [96]u8 = undefined,
    err_len: usize = 0,

    pub fn init(alloc: Allocator, table: *dissect.Table) State {
        var raw: [8]u8 = undefined;
        std.crypto.random.bytes(&raw);
        return .{ .alloc = alloc, .table = table, .token = std.fmt.bytesToHex(raw, .lower) };
    }
};

pub fn setKeylog(st: *State, path: []const u8) !void {
    const kl = try tls.Keylog.load(st.alloc, path);
    const p = try st.alloc.dupe(u8, path);
    st.ctl.lock();
    defer st.ctl.unlock();
    if (st.keylog) |*old| old.entries.deinit(st.alloc);
    st.keylog = kl;
    st.keylog_path = p;
}

pub fn serve(st: *State, port: u16) !void {
    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    var server = try addr.listen(.{ .reuse_address = true });
    defer server.deinit();
    while (true) {
        const conn = server.accept() catch continue;
        const t = std.Thread.spawn(.{}, handle, .{ st, conn }) catch {
            conn.stream.close();
            continue;
        };
        t.detach();
    }
}

// ------------------------------------------------------------------ helpers

fn send(stream: std.net.Stream, code: u16, ctype: []const u8, body: []const u8) void {
    const reason = switch (code) {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        else => "Error",
    };
    var hdr: [320]u8 = undefined;
    const h = std.fmt.bufPrint(&hdr, "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", .{ code, reason, ctype, body.len }) catch return;
    stream.writeAll(h) catch return;
    stream.writeAll(body) catch {};
}

fn jstr(w: anytype, s: []const u8) !void {
    try w.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0...8, 11, 12, 14...31 => try w.print("\\u{x:0>4}", .{c}),
            127...255 => try w.writeByte('?'),
            else => try w.writeByte(c),
        }
    }
    try w.writeByte('"');
}

fn urlDecode(a: Allocator, s: []const u8) ![]u8 {
    var out = try a.alloc(u8, s.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '+') {
            out[n] = ' ';
        } else if (s[i] == '%' and i + 2 < s.len) {
            out[n] = std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch '%';
            if (out[n] != '%') i += 2;
        } else {
            out[n] = s[i];
        }
        n += 1;
    }
    return out[0..n];
}

fn qparam(a: Allocator, q: []const u8, name: []const u8) !?[]u8 {
    var it = std.mem.splitScalar(u8, q, '&');
    while (it.next()) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
        if (std.mem.eql(u8, kv[0..eq], name)) return try urlDecode(a, kv[eq + 1 ..]);
    }
    return null;
}

fn flowJson(a: Allocator, w: anytype, f: *const dissect.Flow) !void {
    try w.print("{{\"id\":{d},\"proto\":{d},\"app\":", .{ f.id, f.proto });
    try jstr(w, f.app);
    try w.writeAll(",\"label\":");
    try jstr(w, f.label());
    try w.print(",\"sip\":\"{}\",\"client\":\"{}:{d}\",\"server\":\"{}:{d}\",\"packets\":{d},\"bytes\":{d},\"first\":{d},\"last\":{d},\"priv\":{}", .{ f.server, f.client, f.cport, f.server, f.sport, f.packets, f.bytes, f.first_ms, f.last_ms, f.server.isPrivate() });
    try w.writeAll(",\"http\":");
    try jstr(w, f.http.get());
    try w.writeAll(",\"banner\":");
    try jstr(w, f.banner.get());
    var rb = std.ArrayList(u8).init(a);
    try suspect.reasons(f, rb.writer());
    try w.writeAll(",\"sus\":");
    try jstr(w, rb.items);
    try w.writeByte('}');
}

fn textJson(w: anytype, text: []const u8) !void {
    try w.writeAll("{\"text\":");
    try jstr(w, text);
    try w.writeByte('}');
}

fn captureMain(st: *State, iface: ?[]const u8) void {
    capture.live(st.table, iface, &st.stop, 0) catch |e| {
        const msg = std.fmt.bufPrint(&st.err_buf, "capture failed: {s} (needs root, Linux)", .{@errorName(e)}) catch "capture failed";
        st.err_len = msg.len;
    };
    st.capturing.store(false, .release);
}

fn stopCapture(st: *State) void {
    st.ctl.lock();
    defer st.ctl.unlock();
    st.stop.store(true, .release);
    if (st.cap_thread) |t| {
        t.join();
        st.cap_thread = null;
    }
    st.capturing.store(false, .release);
}

fn startCapture(st: *State, iface: ?[]const u8) !void {
    st.ctl.lock();
    defer st.ctl.unlock();
    if (st.capturing.load(.acquire)) return error.AlreadyCapturing;
    if (st.cap_thread) |t| {
        t.join();
        st.cap_thread = null;
    }
    const name: ?[]const u8 = if (iface) |i| (if (i.len > 0) try st.alloc.dupe(u8, i) else null) else null;
    st.stop.store(false, .release);
    st.err_len = 0;
    st.capturing.store(true, .release);
    st.cap_thread = std.Thread.spawn(.{}, captureMain, .{ st, name }) catch |e| {
        st.capturing.store(false, .release);
        return e;
    };
}

// ------------------------------------------------------------------ routing

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn route(st: *State, a: Allocator, path: []const u8, q: []const u8, body: *std.ArrayList(u8), ctype: *[]const u8) !u16 {
    const w = body.writer();
    if (eq(path, "/")) {
        ctype.* = "text/html; charset=utf-8";
        try w.writeAll(index_html);
        return 200;
    }
    ctype.* = "application/json";
    if (!std.mem.startsWith(u8, path, "/api/")) return 404;
    const tok = (try qparam(a, q, "t")) orelse "";
    if (!eq(tok, &st.token)) {
        try w.writeAll("{\"error\":\"bad token\"}");
        return 403;
    }
    const ep = path[5..];

    if (eq(ep, "status")) {
        st.table.mutex.lock();
        const nf = st.table.list.items.len;
        const np = st.table.packets;
        st.table.mutex.unlock();
        try w.print("{{\"capturing\":{},\"flows\":{d},\"packets\":{d},\"keylog\":", .{ st.capturing.load(.acquire), nf, np });
        try jstr(w, st.keylog_path);
        try w.writeAll(",\"error\":");
        try jstr(w, st.err_buf[0..st.err_len]);
        try w.writeByte('}');
    } else if (eq(ep, "flows")) {
        st.table.mutex.lock();
        defer st.table.mutex.unlock();
        try w.writeByte('[');
        for (st.table.list.items, 0..) |f, i| {
            if (i > 0) try w.writeByte(',');
            try flowJson(a, w, f);
        }
        try w.writeByte(']');
    } else if (eq(ep, "capture")) {
        const action = (try qparam(a, q, "action")) orelse "";
        if (eq(action, "start")) {
            startCapture(st, try qparam(a, q, "iface")) catch |e| {
                try w.print("{{\"error\":\"{s}\"}}", .{@errorName(e)});
                return 200;
            };
        } else stopCapture(st);
        try w.writeAll("{\"ok\":true}");
    } else if (eq(ep, "clear")) {
        st.table.clear();
        try w.writeAll("{\"ok\":true}");
    } else if (eq(ep, "load")) {
        const p = (try qparam(a, q, "path")) orelse "";
        st.table.clear();
        capture.readPcap(st.alloc, p, st.table) catch |e| {
            try w.print("{{\"error\":\"{s}\"}}", .{@errorName(e)});
            return 200;
        };
        try w.writeAll("{\"ok\":true}");
    } else if (eq(ep, "keylog")) {
        const p = (try qparam(a, q, "path")) orelse "";
        setKeylog(st, p) catch |e| {
            try w.print("{{\"error\":\"{s}\"}}", .{@errorName(e)});
            return 200;
        };
        try w.writeAll("{\"ok\":true}");
    } else if (eq(ep, "decrypt")) {
        const id = std.fmt.parseInt(u32, (try qparam(a, q, "id")) orelse "0", 10) catch 0;
        const kl = st.keylog orelse {
            try w.writeAll("{\"error\":\"set a key log file first\"}");
            return 200;
        };
        const s = st.table.flowStreams(a, id) catch |e| {
            try w.print("{{\"error\":\"{s}\"}}", .{@errorName(e)});
            return 200;
        };
        const res = tls.decryptFlow(a, &kl, s[0], s[1]) catch |e| {
            try w.print("{{\"error\":\"{s}\"}}", .{@errorName(e)});
            return 200;
        };
        try w.writeAll("{\"client\":");
        try jstr(w, res.client);
        try w.writeAll(",\"server\":");
        try jstr(w, res.server);
        try w.writeByte('}');
    } else if (eq(ep, "lookup") or eq(ep, "enrich") or eq(ep, "whois") or eq(ep, "trace") or eq(ep, "scan")) {
        const target = (try qparam(a, q, "target")) orelse "";
        var tb = std.ArrayList(u8).init(a);
        const tw = tb.writer();
        if (target.len == 0 or target.len > 253) {
            try tw.writeAll("enter a target");
        } else if (eq(ep, "lookup") or eq(ep, "enrich")) {
            try nt.lookup(a, target, tw);
        } else if (eq(ep, "whois")) {
            nt.whois(a, target, tw) catch |e| try tw.print("whois error: {s}\n", .{@errorName(e)});
        } else if (eq(ep, "trace")) {
            if (dissect.parseAddr(target)) |ad| try nt.trace(tw, ad, 20) else try tw.writeAll("trace needs an IP address");
        } else {
            const ok = (try qparam(a, q, "ok")) orelse "";
            if (!eq(ok, "1")) {
                try tw.writeAll("Scanning requires confirming you own or have permission to test the target.");
            } else {
                const spec = (try qparam(a, q, "ports")) orelse "";
                const ports: []const u16 = if (spec.len == 0) &nt.default_ports else nt.parsePorts(a, spec) catch &nt.default_ports;
                if (ports.len > 4096) {
                    try tw.writeAll("too many ports (max 4096)");
                } else {
                    try nt.scan(a, target, ports, 800, 64, tw);
                }
            }
        }
        try textJson(w, tb.items);
    } else {
        try w.writeAll("{\"error\":\"unknown endpoint\"}");
        return 404;
    }
    return 200;
}

fn handle(st: *State, conn: std.net.Server.Connection) void {
    defer conn.stream.close();
    var arena = std.heap.ArenaAllocator.init(st.alloc);
    defer arena.deinit();
    const a = arena.allocator();

    var buf: [8192]u8 = undefined;
    const n = conn.stream.read(&buf) catch return;
    const req = buf[0..n];
    const eol = std.mem.indexOfScalar(u8, req, '\r') orelse return;
    var parts = std.mem.splitScalar(u8, req[0..eol], ' ');
    const method = parts.next() orelse return;
    const target = parts.next() orelse return;
    if (!eq(method, "GET")) return send(conn.stream, 405, "text/plain", "GET only");

    // DNS-rebinding guard: the Host header must be loopback.
    const hi = std.ascii.indexOfIgnoreCase(req, "\r\nhost:") orelse return send(conn.stream, 403, "text/plain", "no host");
    const hs = hi + 7;
    const he = std.mem.indexOfScalarPos(u8, req, hs, '\r') orelse req.len;
    const hv = std.mem.trim(u8, req[hs..he], " ");
    if (!std.mem.startsWith(u8, hv, "127.0.0.1:") and !std.mem.startsWith(u8, hv, "localhost:"))
        return send(conn.stream, 403, "text/plain", "bad host");

    const qi = std.mem.indexOfScalar(u8, target, '?');
    const path = if (qi) |i| target[0..i] else target;
    const query = if (qi) |i| target[i + 1 ..] else "";

    var body = std.ArrayList(u8).init(a);
    var ctype: []const u8 = "text/plain";
    const code = route(st, a, path, query, &body, &ctype) catch |e| blk: {
        body.clearRetainingCapacity();
        ctype = "application/json";
        body.writer().print("{{\"error\":\"{s}\"}}", .{@errorName(e)}) catch {};
        break :blk @as(u16, 500);
    };
    send(conn.stream, code, ctype, body.items);
}
