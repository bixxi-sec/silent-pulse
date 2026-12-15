#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <vector>

#include "silent_pulse/net/packet.hpp"
#include "silent_pulse/recon/fingerprint.hpp"
#include "silent_pulse/recon/tls_ja3.hpp"

namespace {

std::vector<std::byte> to_bytes(std::initializer_list<std::uint8_t> list) {
    std::vector<std::byte> out;
    out.reserve(list.size());
    for (std::uint8_t b : list) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

void test_linux_tcp_syn_fingerprint() {
    silent_pulse::net::Ipv4Header ip{};
    ip.ttl = 63;        // 1 hop away from initial TTL 64
    ip.flags = 0x02U;   // DF set

    // Classic Linux TCP options: MSS(1460), SACK_PERM, TS, NOP, WSCALE(7)
    const auto opts = to_bytes({
        0x02, 0x04, 0x05, 0xb4,                                // MSS = 1460
        0x04, 0x02,                                            // SACK Permitted
        0x08, 0x0a, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00,  // Timestamps
        0x01,                                                  // NOP
        0x03, 0x03, 0x07,                                      // Window Scale = 7
    });

    silent_pulse::net::TcpHeader tcp{};
    tcp.flags = 0x02U;  // SYN
    tcp.window_size = 64240;
    tcp.options = opts;

    const auto fp = silent_pulse::recon::fingerprint_tcp_syn(ip, tcp);
    assert(fp.has_value());
    assert(fp->os_family == silent_pulse::recon::OsFamily::kLinux);
    assert(fp->inferred_initial_ttl == 64);
    assert(fp->options.layout_signature == "M,S,T,N,W");
    assert(fp->options.mss.has_value() && *fp->options.mss == 1460);
    assert(fp->options.window_scale.has_value() && *fp->options.window_scale == 7);
    assert(fp->confidence >= 90);
}

void test_windows_tcp_syn_fingerprint() {
    silent_pulse::net::Ipv4Header ip{};
    ip.ttl = 128;
    ip.flags = 0x02U;  // DF set

    // Classic Windows TCP options: MSS(1460), NOP, WSCALE(8), NOP, NOP, SACK_PERM
    const auto opts = to_bytes({
        0x02, 0x04, 0x05, 0xb4,
        0x01,
        0x03, 0x03, 0x08,
        0x01,
        0x01,
        0x04, 0x02,
    });

    silent_pulse::net::TcpHeader tcp{};
    tcp.flags = 0x02U;  // SYN
    tcp.window_size = 64240;
    tcp.options = opts;

    const auto fp = silent_pulse::recon::fingerprint_tcp_syn(ip, tcp);
    assert(fp.has_value());
    assert(fp->os_family == silent_pulse::recon::OsFamily::kWindows);
    assert(fp->inferred_initial_ttl == 128);
    assert(fp->options.layout_signature == "M,N,W,N,N,S");
    assert(!fp->options.has_timestamp);
    assert(fp->confidence >= 85);
}

void test_macos_tcp_syn_fingerprint() {
    silent_pulse::net::Ipv4Header ip{};
    ip.ttl = 64;
    ip.flags = 0x02U;

    // Classic macOS/BSD TCP options: MSS(1460), NOP, WSCALE(6), NOP, NOP, TS, SACK_PERM, EOL
    const auto opts = to_bytes({
        0x02, 0x04, 0x05, 0xb4,
        0x01,
        0x03, 0x03, 0x06,
        0x01,
        0x01,
        0x08, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x02,
        0x00,
    });

    silent_pulse::net::TcpHeader tcp{};
    tcp.flags = 0x02U;
    tcp.window_size = 65535;
    tcp.options = opts;

    const auto fp = silent_pulse::recon::fingerprint_tcp_syn(ip, tcp);
    assert(fp.has_value());
    assert(fp->os_family == silent_pulse::recon::OsFamily::kMacOsOrBsd);
    assert(fp->options.layout_signature == "M,N,W,N,N,T,S,E");
    assert(fp->confidence >= 85);

    // Non-SYN (SYN+ACK) should return nullopt
    tcp.flags = 0x12U;
    assert(!silent_pulse::recon::fingerprint_tcp_syn(ip, tcp).has_value());
}

void test_md5_rfc1321_vectors() {
    assert(silent_pulse::recon::md5_hex("") == "d41d8cd98f00b204e9800998ecf8427e");
    assert(silent_pulse::recon::md5_hex("abc") == "900150983cd24fb0d6963f7d28e17f72");
    assert(silent_pulse::recon::md5_hex("message digest") == "f96b697d7cb7938d525a2f31aaf161d0");
}

void test_tls_client_hello_ja3() {
    // Handcrafted TLS 1.2 ClientHello with GREASE values, SNI="lab.local",
    // Supported Groups (x25519=29, secp256r1=23), EC Point Formats (uncompressed=0)
    std::vector<std::uint8_t> body;
    auto push_u16 = [&body](std::uint16_t v) {
        body.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
        body.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    };

    // ClientVersion: TLS 1.2 (0x0303 = 771)
    push_u16(0x0303);
    // Random: 32 bytes
    for (int i = 0; i < 32; ++i) {
        body.push_back(static_cast<std::uint8_t>(i));
    }
    // Session ID len = 0
    body.push_back(0x00);

    // Cipher Suites: GREASE (0x0a0a), TLS_AES_128_GCM_SHA256 (0x1301=4865), TLS_CHACHA20_POLY1305 (0x1303=4867)
    push_u16(6);
    push_u16(0x0a0a);  // GREASE -> must be filtered out
    push_u16(0x1301);
    push_u16(0x1303);

    // Compression methods: 1 method (null = 0x00)
    body.push_back(0x01);
    body.push_back(0x00);

    // Build Extensions
    std::vector<std::uint8_t> exts;
    auto push_ext_u16 = [&exts](std::uint16_t v) {
        exts.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
        exts.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    };

    // GREASE Extension (0x2a2a, len 0) -> must be filtered out
    push_ext_u16(0x2a2a);
    push_ext_u16(0x0000);

    // Extension 0x0000: SNI ("lab.local", 9 chars)
    const std::string host = "lab.local";
    push_ext_u16(0x0000);
    push_ext_u16(static_cast<std::uint16_t>(host.size() + 5));
    push_ext_u16(static_cast<std::uint16_t>(host.size() + 3));
    exts.push_back(0x00);  // host_name
    push_ext_u16(static_cast<std::uint16_t>(host.size()));
    for (char ch : host) {
        exts.push_back(static_cast<std::uint8_t>(ch));
    }

    // Extension 0x000a (10): Supported Groups (GREASE 0x4a4a, x25519=29, secp256r1=23)
    push_ext_u16(0x000a);
    push_ext_u16(8);
    push_ext_u16(6);
    push_ext_u16(0x4a4a);  // GREASE -> must be filtered out
    push_ext_u16(29);
    push_ext_u16(23);

    // Extension 0x000b (11): EC Point Formats (len 1, uncompressed=0)
    push_ext_u16(0x000b);
    push_ext_u16(2);
    exts.push_back(1);
    exts.push_back(0);

    // Append extensions length + extensions
    push_u16(static_cast<std::uint16_t>(exts.size()));
    body.insert(body.end(), exts.begin(), exts.end());

    // Wrap in Handshake header (type=0x01, len=3 bytes) + TLS Record header (0x16, 0x0301, len=2 bytes)
    const std::size_t hs_total = 4 + body.size();
    std::vector<std::byte> record;
    record.reserve(5 + hs_total);
    record.push_back(std::byte{0x16});  // Handshake
    record.push_back(std::byte{0x03});
    record.push_back(std::byte{0x01});  // Record Version TLS 1.0
    record.push_back(static_cast<std::byte>((hs_total >> 8U) & 0xFFU));
    record.push_back(static_cast<std::byte>(hs_total & 0xFFU));

    record.push_back(std::byte{0x01});  // ClientHello
    record.push_back(static_cast<std::byte>((body.size() >> 16U) & 0xFFU));
    record.push_back(static_cast<std::byte>((body.size() >> 8U) & 0xFFU));
    record.push_back(static_cast<std::byte>(body.size() & 0xFFU));
    for (std::uint8_t b : body) {
        record.push_back(static_cast<std::byte>(b));
    }

    const auto tls = silent_pulse::recon::parse_tls_client_hello(record);
    assert(tls.has_value());
    assert(tls->client_version == 771);
    assert(tls->sni.has_value() && *tls->sni == "lab.local");
    assert(tls->ja3_string == "771,4865-4867,0-10-11,29-23,0");
    assert(tls->ja3_hash.size() == 32);
    assert(tls->ja3_hash == silent_pulse::recon::md5_hex("771,4865-4867,0-10-11,29-23,0"));
}

}  // namespace

int main() {
    test_linux_tcp_syn_fingerprint();
    test_windows_tcp_syn_fingerprint();
    test_macos_tcp_syn_fingerprint();
    test_md5_rfc1321_vectors();
    test_tls_client_hello_ja3();
    std::cout << "[PASS] All Phase 1.3 OS & TLS/JA3 fingerprint tests passed.\n";
    return 0;
}
