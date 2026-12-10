//! Live capture (Linux AF_PACKET, needs root / CAP_NET_RAW) and classic pcap reading.
const std = @import("std");
const posix = std.posix;
const dissect = @import("dissect.zig");

pub fn readPcap(alloc: std.mem.Allocator, path: []const u8, table: *dissect.Table) !void {
    const data = try std.fs.cwd().readFileAlloc(alloc, path, 512 * 1024 * 1024);
    defer alloc.free(data);
    if (data.len < 24) return error.NotPcap;
    const magic = std.mem.readInt(u32, data[0..4], .little);
    if (magic == 0x0a0d0d0a) return error.PcapngNotSupported; // convert: editcap -F pcap in.pcapng out.pcap
    var endian: std.builtin.Endian = .little;
    var nano = false;
    switch (magic) {
        0xa1b2c3d4 => {},
        0xa1b23c4d => {
            nano = true;
        },
        0xd4c3b2a1 => {
            endian = .big;
        },
        0x4d3cb2a1 => {
            endian = .big;
            nano = true;
        },
        else => return error.NotPcap,
    }
    if (std.mem.readInt(u32, data[20..24], endian) != 1) return error.UnsupportedLinkType; // Ethernet only
    var pos: usize = 24;
    while (pos + 16 <= data.len) {
        const sec = std.mem.readInt(u32, data[pos..][0..4], endian);
        const frac = std.mem.readInt(u32, data[pos + 4 ..][0..4], endian);
        const incl: usize = std.mem.readInt(u32, data[pos + 8 ..][0..4], endian);
        pos += 16;
        if (pos + incl > data.len) break;
        const div: i64 = if (nano) 1_000_000 else 1000;
        const ts: i64 = @as(i64, sec) * 1000 + @divTrunc(@as(i64, frac), div);
        if (dissect.parse(ts, data[pos..][0..incl])) |p| table.add(p);
        pos += incl;
    }
}

/// Capture until `stop` is set or `max_secs` elapsed (0 = no limit).
pub fn live(table: *dissect.Table, iface: ?[]const u8, stop: *std.atomic.Value(bool), max_secs: u32) !void {
    const sock = try posix.socket(posix.AF.PACKET, posix.SOCK.RAW, std.mem.nativeToBig(u16, 0x0003));
    defer posix.close(sock);
    if (iface) |name| try posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.BINDTODEVICE, name);
    const buf = try std.heap.page_allocator.alloc(u8, 65536);
    defer std.heap.page_allocator.free(buf);
    const deadline: i64 = if (max_secs > 0) std.time.milliTimestamp() + @as(i64, max_secs) * 1000 else std.math.maxInt(i64);
    var pfd = [_]posix.pollfd{.{ .fd = sock, .events = posix.POLL.IN, .revents = 0 }};
    while (!stop.load(.acquire) and std.time.milliTimestamp() < deadline) {
        const n = posix.poll(&pfd, 500) catch continue;
        if (n == 0) continue;
        const got = posix.recvfrom(sock, buf, 0, null, null) catch continue;
        if (dissect.parse(std.time.milliTimestamp(), buf[0..got])) |p| table.add(p);
    }
}
