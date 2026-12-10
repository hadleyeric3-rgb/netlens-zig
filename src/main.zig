//! netlens - capture, dissect, group, enrich, scan and (with your own keys) decrypt traffic. All Zig.
const std = @import("std");
const dissect = @import("dissect.zig");
const capture = @import("capture.zig");
const nt = @import("net_tools.zig");
const suspect = @import("suspect.zig");
const tls = @import("tls.zig");
const web = @import("web.zig");

const usage =
    \\netlens - packet capture / analysis / scanner with a web UI
    \\
    \\  netlens web [--port 8080] [--keylog keys.log]    web interface (open the printed URL)
    \\  netlens capture [-i iface] [-d secs] [--keylog f] [--decrypt ID]   live capture (root, Linux)
    \\  netlens read file.pcap [--keylog f] [--decrypt ID]                 analyse a pcap
    \\  netlens lookup <domain|ip>                       DNS records, rDNS, ASN
    \\  netlens whois <ip|domain>
    \\  netlens trace <ip>                               traceroute (root)
    \\  netlens scan <host> [-p 1-1024,3389] [-t ms] [-j threads]
    \\
    \\Only capture, decrypt and scan systems you own or are authorised to test.
    \\
;

fn opt(rest: []const []const u8, name: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i + 1 < rest.len) : (i += 1) {
        if (std.mem.eql(u8, rest[i], name)) return rest[i + 1];
    }
    return null;
}

fn lessFlow(_: void, a: *dissect.Flow, b: *dissect.Flow) bool {
    const c = std.mem.order(u8, a.app, b.app);
    if (c != .eq) return c == .lt;
    return a.bytes > b.bytes;
}

fn report(alloc: std.mem.Allocator, table: *dissect.Table, w: anytype) !void {
    const items = table.list.items;
    std.mem.sort(*dissect.Flow, items, {}, lessFlow);
    try w.print("{d} packets, {d} flows\n", .{ table.packets, items.len });
    var last: []const u8 = "";
    for (items) |f| {
        if (!std.mem.eql(u8, f.app, last)) {
            try w.print("\n[{s}]\n", .{f.app});
            last = f.app;
        }
        const lab = f.label();
        try w.print("  #{d} {s}{s}{}:{d} -> {}:{d}  {d}pk {d}B", .{ f.id, lab, if (lab.len > 0) "  " else "", f.client, f.cport, f.server, f.sport, f.packets, f.bytes });
        if (f.http.len > 0) try w.print("  {s}", .{f.http.get()});
        var rb = std.ArrayList(u8).init(alloc);
        defer rb.deinit();
        try suspect.reasons(f, rb.writer());
        if (rb.items.len > 0) try w.print("\n      ! {s}", .{rb.items});
        try w.writeByte('\n');
    }
}

fn printable(w: anytype, s: []const u8) !void {
    for (s) |c| {
        if (c == '\n' or c == '\r' or c == '\t' or (c >= 32 and c < 127)) try w.writeByte(c) else try w.writeByte('.');
    }
    try w.writeByte('\n');
}

fn decryptPrint(alloc: std.mem.Allocator, table: *dissect.Table, kl_path: []const u8, id: u32, w: anytype) !void {
    var kl = try tls.Keylog.load(alloc, kl_path);
    defer kl.entries.deinit(alloc);
    const s = try table.flowStreams(alloc, id);
    defer alloc.free(s[0]);
    defer alloc.free(s[1]);
    const res = try tls.decryptFlow(alloc, &kl, s[0], s[1]);
    defer alloc.free(res.client);
    defer alloc.free(res.server);
    try w.print("== flow #{d} client -> server ({d} bytes) ==\n", .{ id, res.client.len });
    try printable(w, res.client);
    try w.print("== server -> client ({d} bytes) ==\n", .{res.server.len});
    try printable(w, res.server);
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    const alloc = gpa.allocator();
    const out = std.io.getStdOut().writer();

    const argv = try std.process.argsAlloc(alloc);
    var list = std.ArrayList([]const u8).init(alloc);
    for (argv[1..]) |a| try list.append(a);
    const args = list.items;
    if (args.len == 0) return out.writeAll(usage);
    const cmd = args[0];
    const rest = args[1..];
    const eql = std.mem.eql;

    if (eql(u8, cmd, "web")) {
        var table = dissect.Table.init(alloc);
        var st = web.State.init(alloc, &table);
        if (opt(rest, "--keylog")) |p| web.setKeylog(&st, p) catch |e| try out.print("keylog: {s}\n", .{@errorName(e)});
        const port = if (opt(rest, "--port")) |p| try std.fmt.parseInt(u16, p, 10) else 8080;
        try out.print("open  http://127.0.0.1:{d}/?t={s}\n", .{ port, st.token });
        try web.serve(&st, port);
    } else if (eql(u8, cmd, "capture") or eql(u8, cmd, "read")) {
        var table = dissect.Table.init(alloc);
        if (eql(u8, cmd, "read")) {
            if (rest.len == 0) return out.writeAll(usage);
            try capture.readPcap(alloc, rest[0], &table);
        } else {
            var stop = std.atomic.Value(bool).init(false);
            const secs = if (opt(rest, "-d")) |d| try std.fmt.parseInt(u32, d, 10) else 10;
            try out.print("capturing {d}s...\n", .{secs});
            capture.live(&table, opt(rest, "-i"), &stop, secs) catch |e| {
                try out.print("capture failed: {s} (needs root / CAP_NET_RAW, Linux only)\n", .{@errorName(e)});
                return;
            };
        }
        try report(alloc, &table, out);
        if (opt(rest, "--decrypt")) |ids| {
            const kp = opt(rest, "--keylog") orelse return out.writeAll("--decrypt needs --keylog\n");
            decryptPrint(alloc, &table, kp, try std.fmt.parseInt(u32, ids, 10), out) catch |e|
                try out.print("decrypt failed: {s}\n", .{@errorName(e)});
        }
    } else if (eql(u8, cmd, "lookup") and rest.len > 0) {
        try nt.lookup(alloc, rest[0], out);
    } else if (eql(u8, cmd, "whois") and rest.len > 0) {
        nt.whois(alloc, rest[0], out) catch |e| try out.print("whois error: {s}\n", .{@errorName(e)});
    } else if (eql(u8, cmd, "trace") and rest.len > 0) {
        const a = dissect.parseAddr(rest[0]) orelse return out.writeAll("trace needs an IP address\n");
        try nt.trace(out, a, 20);
    } else if (eql(u8, cmd, "scan") and rest.len > 0) {
        const ports: []const u16 = if (opt(rest, "-p")) |p| try nt.parsePorts(alloc, p) else &nt.default_ports;
        const t = if (opt(rest, "-t")) |x| try std.fmt.parseInt(i32, x, 10) else 1000;
        const j = if (opt(rest, "-j")) |x| try std.fmt.parseInt(usize, x, 10) else 64;
        try nt.scan(alloc, rest[0], ports, t, j, out);
    } else {
        try out.writeAll(usage);
    }
}

test {
    _ = @import("dissect.zig");
    _ = @import("tls.zig");
    _ = @import("suspect.zig");
}
