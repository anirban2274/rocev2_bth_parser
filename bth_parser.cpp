#include "bth_parser.hpp"

#include <cstdint>
#include <string>

namespace {
constexpr std::size_t kEthernetHeaderLength = 14;
constexpr std::size_t kMinimumIPv4HeaderLength = 20;
constexpr std::size_t kUDPHeaderLength = 8;
constexpr std::size_t kBTHLength = 12;
constexpr std::uint16_t kIPv4EtherType = 0x0800;
constexpr std::uint8_t kUDPProtocol = 17;
constexpr std::uint16_t kRoCEv2UDPPort = 4791;

std::uint16_t readBigEndian16(const std::uint8_t* data) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8U) |
        static_cast<std::uint16_t>(data[1]));
}

std::uint32_t readBigEndian24(const std::uint8_t* data) {
    return (static_cast<std::uint32_t>(data[0]) << 16U) |
           (static_cast<std::uint32_t>(data[1]) << 8U) |
           static_cast<std::uint32_t>(data[2]);
}

std::string formatIPv4Address(const std::uint8_t* address) {
    return std::to_string(static_cast<unsigned int>(address[0])) + "." +
           std::to_string(static_cast<unsigned int>(address[1])) + "." +
           std::to_string(static_cast<unsigned int>(address[2])) + "." +
           std::to_string(static_cast<unsigned int>(address[3]));
}
} // namespace

std::optional<RoCEv2Header> parseRoCEv2Header(const std::uint8_t* frame,
                                             std::size_t frame_len) {
    if (frame == nullptr || frame_len < kEthernetHeaderLength) {
        return std::nullopt;
    }

    // Ethernet II: only untagged IPv4 frames are in scope for this task.
    const std::uint16_t ether_type = readBigEndian16(frame + 12);
    if (ether_type != kIPv4EtherType) {
        return std::nullopt;
    }

    const std::size_t ip_offset = kEthernetHeaderLength;
    if (frame_len - ip_offset < kMinimumIPv4HeaderLength) {
        return std::nullopt;
    }

    const std::uint8_t version = static_cast<std::uint8_t>(frame[ip_offset] >> 4U);
    const std::uint8_t ihl_words = static_cast<std::uint8_t>(frame[ip_offset] & 0x0FU);
    if (version != 4U || ihl_words < 5U) {
        return std::nullopt;
    }

    // IHL is expressed in 32-bit words; use it instead of assuming 20 bytes.
    const std::size_t ip_header_len = static_cast<std::size_t>(ihl_words) * 4U;
    if (ip_header_len > frame_len - ip_offset) {
        return std::nullopt;
    }

    const std::uint16_t ip_total_len = readBigEndian16(frame + ip_offset + 2U);
    if (ip_total_len < ip_header_len + kUDPHeaderLength + kBTHLength) {
        return std::nullopt;
    }

    if (frame[ip_offset + 9U] != kUDPProtocol) {
        return std::nullopt;
    }

    // A non-initial IPv4 fragment does not begin with a UDP header.
    const std::uint16_t flags_and_fragment_offset =
        readBigEndian16(frame + ip_offset + 6U);
    if ((flags_and_fragment_offset & 0x1FFFU) != 0U) {
        return std::nullopt;
    }

    const std::size_t udp_offset = ip_offset + ip_header_len;
    if (udp_offset > frame_len || frame_len - udp_offset < kUDPHeaderLength) {
        return std::nullopt;
    }

    const std::uint16_t destination_port = readBigEndian16(frame + udp_offset + 2U);
    if (destination_port != kRoCEv2UDPPort) {
        return std::nullopt;
    }

    const std::uint16_t udp_len = readBigEndian16(frame + udp_offset + 4U);
    const std::size_t ip_payload_len =
        static_cast<std::size_t>(ip_total_len) - ip_header_len;
    if (udp_len < kUDPHeaderLength + kBTHLength ||
        static_cast<std::size_t>(udp_len) > ip_payload_len) {
        return std::nullopt;
    }

    const std::size_t bth_offset = udp_offset + kUDPHeaderLength;
    if (bth_offset > frame_len || frame_len - bth_offset < kBTHLength) {
        return std::nullopt;
    }

    const std::uint8_t* bth = frame + bth_offset;

    RoCEv2Header result;
    result.src_ip = formatIPv4Address(frame + ip_offset + 12U);
    result.dst_ip = formatIPv4Address(frame + ip_offset + 16U);
    result.ecn_ce = (frame[ip_offset + 1U] & 0x03U) == 0x03U;
    result.opcode = bth[0];
    result.pkey = readBigEndian16(bth + 2U);
    result.dest_qp = readBigEndian24(bth + 5U);
    result.psn = readBigEndian24(bth + 9U);

    return result;
}
