#ifndef ROCEV2_BTH_PARSER_HPP
#define ROCEV2_BTH_PARSER_HPP

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

// Fields extracted from the 12-byte RoCEv2 Base Transport Header (BTH),
// together with the IPv4 addresses and ECN Congestion Experienced flag.
struct RoCEv2Header {
    std::string src_ip;
    std::string dst_ip;
    bool ecn_ce = false;
    std::uint8_t opcode = 0;
    std::uint16_t pkey = 0;
    std::uint32_t dest_qp = 0; // 24-bit value, stored in a 32-bit integer.
    std::uint32_t psn = 0;     // 24-bit value, stored in a 32-bit integer.
};

// Returns a parsed header only when frame is an untagged Ethernet / IPv4 / UDP
// packet addressed to UDP destination port 4791 and contains a complete BTH.
// All packet reads are bounds-checked. Non-matching and malformed frames return
// std::nullopt.
std::optional<RoCEv2Header> parseRoCEv2Header(const std::uint8_t* frame,
                                             std::size_t frame_len);

#endif // ROCEV2_BTH_PARSER_HPP
