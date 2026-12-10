# netlens (Zig)

One static binary: packet capture, dissection, flow grouping, enrichment, suspect-host scanning,
TLS 1.3 decryption of your own sessions, and a built-in web UI. No Python, no libpcap, no external tools.

> Only capture, decrypt and scan networks and hosts you own or are explicitly authorised to test.

## Build (Zig 0.13.0)
    zig build -Doptimize=ReleaseFast        # -> zig-out/bin/netlens
    zig build test                          # unit tests (SNI parser, flow table, heuristics, TLS1.3 round-trip)

## Web UI
    sudo ./zig-out/bin/netlens web --keylog keys.log
    # open the printed URL: http://127.0.0.1:8080/?t=<token>
The server listens on 127.0.0.1 only, checks the Host header, and every API call needs the random startup token.
Port scans from the UI require ticking a permission box.

## CLI
    sudo netlens capture -i eth0 -d 30           # live capture (Linux, root)
    netlens read dump.pcap                       # classic pcap (not pcapng: editcap -F pcap in.pcapng out.pcap)
    netlens lookup suspicious.top                # A/AAAA/CNAME/MX/NS/TXT/SOA/CAA + heuristics
    netlens lookup 203.0.113.7                   # rDNS + ASN/prefix/country (Team Cymru)
    netlens whois 203.0.113.7
    sudo netlens trace 203.0.113.7               # raw-ICMP traceroute
    netlens scan host -p 1-1024,3389 -t 800 -j 128

## Decrypting your own traffic
Forward-secret TLS can't be decrypted from the wire; log the session keys on the client:

    SSLKEYLOGFILE=$PWD/keys.log firefox          # or curl / any NSS/OpenSSL-based client
    sudo netlens capture -d 60 --keylog keys.log --decrypt 12      # flow id from the report
In the web UI set the key log path, then press Decrypt on a TLS flow.
Supported: TLS 1.3 with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305. Not supported: TLS 1.2, QUIC, WPA.
HTTP/2 inside TLS is shown as raw bytes (non-printables as dots).

## Layout
    src/dissect.zig    Ethernet/IP/TCP/UDP parsing, app identification (DNS, HTTP, TLS SNI, SSH), flow table + reassembly
    src/capture.zig    AF_PACKET live capture, pcap reader
    src/dnsclient.zig  UDP DNS client, rDNS, Team Cymru ASN lookup
    src/net_tools.zig  lookup, WHOIS, traceroute, TCP connect scanner with banner grabbing
    src/suspect.zig    heuristics (risky ports, DGA-like / abused-TLD domains, TLS without SNI, raw-IP hosts)
    src/tls.zig        key log parser + TLS 1.3 record decryption
    src/web.zig        HTTP server + JSON API;  src/index.html  the UI (embedded)

## Limits
Linux only for live capture/traceroute. TCP reassembly ignores sequence wraparound and gaps. DNS client has no TCP
fallback. Heuristics produce false positives.
