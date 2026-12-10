//! TLS 1.3 decryption of YOUR OWN sessions using an SSLKEYLOGFILE
//! (CLIENT_TRAFFIC_SECRET_0 / SERVER_TRAFFIC_SECRET_0). Suites: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305.
//! TLS 1.2 and forward-secret sessions without a key log cannot be decrypted from the wire.
const std = @import("std");
const crypto = std.crypto;
const Allocator = std.mem.Allocator;

pub const Hkdf256 = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(crypto.hash.sha2.Sha256));
pub const Hkdf384 = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(crypto.hash.sha2.Sha384));

pub const Keylog = struct {
    pub const Entry = struct { client: bool, random: [32]u8, secret: [48]u8, secret_len: u8 };
    entries: std.ArrayListUnmanaged(Entry) = .{},

    pub fn load(alloc: Allocator, path: []const u8) !Keylog {
        const data = try std.fs.cwd().readFileAlloc(alloc, path, 64 * 1024 * 1024);
        defer alloc.free(data);
        var kl = Keylog{};
        errdefer kl.entries.deinit(alloc);
        var lines = std.mem.tokenizeAny(u8, data, "\r\n");
        while (lines.next()) |line| {
            var tk = std.mem.tokenizeScalar(u8, line, ' ');
            const label = tk.next() orelse continue;
            const rnd = tk.next() orelse continue;
            const sec = tk.next() orelse continue;
            const client = std.mem.eql(u8, label, "CLIENT_TRAFFIC_SECRET_0");
            if (!client and !std.mem.eql(u8, label, "SERVER_TRAFFIC_SECRET_0")) continue;
            var e = Entry{ .client = client, .random = undefined, .secret = undefined, .secret_len = 0 };
            const r = std.fmt.hexToBytes(&e.random, rnd) catch continue;
            if (r.len != 32) continue;
            const s = std.fmt.hexToBytes(&e.secret, sec) catch continue;
            e.secret_len = @intCast(s.len);
            try kl.entries.append(alloc, e);
        }
        return kl;
    }

    pub fn find(self: *const Keylog, client: bool, random: *const [32]u8) ?[]const u8 {
        for (self.entries.items) |*e| {
            if (e.client == client and std.mem.eql(u8, &e.random, random)) return e.secret[0..e.secret_len];
        }
        return null;
    }
};

pub fn expandLabel(comptime Hkdf: type, prk: *const [Hkdf.prk_length]u8, label: []const u8, out: []u8) void {
    var info: [64]u8 = undefined;
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = @intCast(6 + label.len);
    @memcpy(info[3..9], "tls13 ");
    @memcpy(info[9..][0..label.len], label);
    const n = 9 + label.len;
    info[n] = 0; // empty context
    Hkdf.expand(out, info[0 .. n + 1], prk.*);
}

fn runDir(comptime Aead: type, comptime Hkdf: type, alloc: Allocator, stream: []const u8, secret: []const u8, out: *std.ArrayList(u8)) !void {
    if (secret.len != Hkdf.prk_length) return error.BadSecretLength;
    var prk: [Hkdf.prk_length]u8 = undefined;
    @memcpy(&prk, secret);
    var key: [Aead.key_length]u8 = undefined;
    var iv: [12]u8 = undefined;
    expandLabel(Hkdf, &prk, "key", &key);
    expandLabel(Hkdf, &prk, "iv", &iv);

    var pos: usize = 0;
    var seq: u64 = 0;
    var started = false;
    while (pos + 5 <= stream.len) {
        const typ = stream[pos];
        const len: usize = std.mem.readInt(u16, stream[pos + 3 ..][0..2], .big);
        if (pos + 5 + len > stream.len) break;
        const rec = stream[pos .. pos + 5 + len];
        pos += 5 + len;
        if (typ != 0x17 or len < 17) continue;
        const clen = len - 16;
        const plain = try alloc.alloc(u8, clen);
        defer alloc.free(plain);
        var tag: [16]u8 = undefined;
        @memcpy(&tag, rec[5 + clen ..][0..16]);
        var nonce = iv;
        var sb: [8]u8 = undefined;
        std.mem.writeInt(u64, &sb, seq, .big);
        for (sb, 0..) |b, i| nonce[4 + i] ^= b;
        var ok = true;
        Aead.decrypt(plain, rec[5..][0..clen], tag, rec[0..5], nonce, key) catch {
            ok = false;
        };
        if (!ok) {
            // Records before the first success belong to the handshake keys; after it, a failure means a gap.
            if (started) break;
            continue;
        }
        started = true;
        seq += 1;
        var j = clen;
        while (j > 0 and plain[j - 1] == 0) j -= 1;
        if (j == 0) continue;
        if (plain[j - 1] == 0x17) try out.appendSlice(plain[0 .. j - 1]);
    }
}

fn decryptDir(alloc: Allocator, suite: u16, stream: []const u8, secret: []const u8, out: *std.ArrayList(u8)) !void {
    const A = crypto.aead;
    switch (suite) {
        0x1301 => try runDir(A.aes_gcm.Aes128Gcm, Hkdf256, alloc, stream, secret, out),
        0x1302 => try runDir(A.aes_gcm.Aes256Gcm, Hkdf384, alloc, stream, secret, out),
        0x1303 => try runDir(A.chacha_poly.ChaCha20Poly1305, Hkdf256, alloc, stream, secret, out),
        else => return error.UnsupportedCipher,
    }
}

fn firstHandshake(stream: []const u8, hs_type: u8) ?[]const u8 {
    var pos: usize = 0;
    while (pos + 6 <= stream.len) {
        const len: usize = std.mem.readInt(u16, stream[pos + 3 ..][0..2], .big);
        if (pos + 5 + len > stream.len) return null;
        if (stream[pos] == 0x16 and stream[pos + 5] == hs_type) return stream[pos .. pos + 5 + len];
        pos += 5 + len;
    }
    return null;
}

pub const Result = struct { client: []u8, server: []u8 };

pub fn decryptFlow(alloc: Allocator, kl: *const Keylog, c2s: []const u8, s2c: []const u8) !Result {
    const ch = firstHandshake(c2s, 1) orelse return error.NoClientHello;
    if (ch.len < 43) return error.NoClientHello;
    const sh = firstHandshake(s2c, 2) orelse return error.NoServerHello;
    if (sh.len < 46) return error.NoServerHello;
    const sid: usize = sh[43];
    if (sh.len < 46 + sid) return error.NoServerHello;
    const suite = std.mem.readInt(u16, sh[44 + sid ..][0..2], .big);

    const random: *const [32]u8 = ch[11..43];
    const cs = kl.find(true, random) orelse return error.NoKeysForSession;
    const ss = kl.find(false, random) orelse return error.NoKeysForSession;

    var cout = std.ArrayList(u8).init(alloc);
    errdefer cout.deinit();
    var sout = std.ArrayList(u8).init(alloc);
    errdefer sout.deinit();
    try decryptDir(alloc, suite, c2s, cs, &cout);
    try decryptDir(alloc, suite, s2c, ss, &sout);
    return .{ .client = try cout.toOwnedSlice(), .server = try sout.toOwnedSlice() };
}

fn testEntry(client: bool, random: [32]u8, byte: u8) Keylog.Entry {
    var s = [_]u8{0} ** 48;
    @memset(s[0..32], byte);
    return .{ .client = client, .random = random, .secret = s, .secret_len = 32 };
}

test "tls13 decrypt roundtrip" {
    const alloc = std.testing.allocator;
    var random: [32]u8 = undefined;
    @memset(&random, 7);
    var csec: [32]u8 = undefined;
    @memset(&csec, 1);

    var ch = [_]u8{0} ** 43;
    ch[0] = 0x16;
    ch[1] = 3;
    ch[2] = 1;
    ch[4] = 38;
    ch[5] = 1;
    @memcpy(ch[11..43], &random);
    var sh = [_]u8{0} ** 46;
    sh[0] = 0x16;
    sh[1] = 3;
    sh[2] = 3;
    sh[4] = 41;
    sh[5] = 2;
    sh[44] = 0x13;
    sh[45] = 0x01;

    const Aead = crypto.aead.aes_gcm.Aes128Gcm;
    var key: [16]u8 = undefined;
    var iv: [12]u8 = undefined;
    expandLabel(Hkdf256, &csec, "key", &key);
    expandLabel(Hkdf256, &csec, "iv", &iv);
    const msg = "GET / HTTP/1.1\r\n\r\n";
    var pt: [msg.len + 1]u8 = undefined;
    @memcpy(pt[0..msg.len], msg);
    pt[msg.len] = 0x17;
    var rec: [5 + pt.len + 16]u8 = undefined;
    rec[0] = 0x17;
    rec[1] = 3;
    rec[2] = 3;
    std.mem.writeInt(u16, rec[3..5], @intCast(pt.len + 16), .big);
    var tag: [16]u8 = undefined;
    Aead.encrypt(rec[5..][0..pt.len], &tag, &pt, rec[0..5], iv, key);
    @memcpy(rec[5 + pt.len ..][0..16], &tag);

    var stream: [ch.len + rec.len]u8 = undefined;
    @memcpy(stream[0..ch.len], &ch);
    @memcpy(stream[ch.len..], &rec);

    var kl = Keylog{};
    defer kl.entries.deinit(alloc);
    try kl.entries.append(alloc, testEntry(true, random, 1));
    try kl.entries.append(alloc, testEntry(false, random, 2));

    const res = try decryptFlow(alloc, &kl, &stream, &sh);
    defer alloc.free(res.client);
    defer alloc.free(res.server);
    try std.testing.expectEqualStrings(msg, res.client);
}
