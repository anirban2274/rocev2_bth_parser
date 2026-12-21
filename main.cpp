#include "bth_parser.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

namespace {
constexpr std::size_t kPcapGlobalHeaderLength = 24;
constexpr std::size_t kPcapRecordHeaderLength = 16;
constexpr std::uint32_t kEthernetLinkType = 1;
constexpr std::uint32_t kMaximumRecordLength = 16U * 1024U * 1024U;

enum class ByteOrder {
    LittleEndian,
    BigEndian
};

struct PcapFormat {
    ByteOrder byte_order;
    bool nanosecond_timestamps;
};

std::uint16_t read16(const std::uint8_t* data, ByteOrder order) {
    if (order == ByteOrder::LittleEndian) {
        return static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(data[0]) |
            (static_cast<std::uint16_t>(data[1]) << 8U));
    }
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8U) |
        static_cast<std::uint16_t>(data[1]));
}

std::uint32_t read32(const std::uint8_t* data, ByteOrder order) {
    if (order == ByteOrder::LittleEndian) {
        return static_cast<std::uint32_t>(data[0]) |
               (static_cast<std::uint32_t>(data[1]) << 8U) |
               (static_cast<std::uint32_t>(data[2]) << 16U) |
               (static_cast<std::uint32_t>(data[3]) << 24U);
    }
    return (static_cast<std::uint32_t>(data[0]) << 24U) |
           (static_cast<std::uint32_t>(data[1]) << 16U) |
           (static_cast<std::uint32_t>(data[2]) << 8U) |
           static_cast<std::uint32_t>(data[3]);
}

bool identifyPcapFormat(const std::array<std::uint8_t, 4>& magic,
                        PcapFormat& format) {
    // Classic PCAP magic numbers: microsecond and nanosecond variants.
    if (magic == std::array<std::uint8_t, 4>{0xD4, 0xC3, 0xB2, 0xA1}) {
        format = {ByteOrder::LittleEndian, false};
    } else if (magic == std::array<std::uint8_t, 4>{0xA1, 0xB2, 0xC3, 0xD4}) {
        format = {ByteOrder::BigEndian, false};
    } else if (magic == std::array<std::uint8_t, 4>{0x4D, 0x3C, 0xB2, 0xA1}) {
        format = {ByteOrder::LittleEndian, true};
    } else if (magic == std::array<std::uint8_t, 4>{0xA1, 0xB2, 0x3C, 0x4D}) {
        format = {ByteOrder::BigEndian, true};
    } else {
        return false;
    }
    return true;
}

std::string hexValue(std::uint32_t value, int width) {
    std::ostringstream output;
    output << "0x" << std::uppercase << std::hex
           << std::setw(width) << std::setfill('0') << value;
    return output.str();
}

void printPacket(std::size_t packet_number, const RoCEv2Header& packet) {
    std::cout << "Packet " << packet_number << ": "
              << packet.src_ip << " -> " << packet.dst_ip
              << " | ECN_CE=" << (packet.ecn_ce ? "true" : "false")
              << " | OpCode=" << hexValue(packet.opcode, 2)
              << " | P_Key=" << hexValue(packet.pkey, 4)
              << " | DestQP=" << hexValue(packet.dest_qp, 6)
              << " | PSN=" << hexValue(packet.psn, 6)
              << '\n';
}

bool readExact(std::ifstream& input, std::uint8_t* destination,
               std::size_t bytes, std::size_t& bytes_read) {
    input.read(reinterpret_cast<char*>(destination),
               static_cast<std::streamsize>(bytes));
    bytes_read = static_cast<std::size_t>(input.gcount());
    return bytes_read == bytes;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <path_to_pcap>\n";
        return 1;
    }

    const std::string input_path = argv[1];
    std::ifstream input(input_path, std::ios::binary);
    if (!input) {
        std::cerr << "Error: could not open PCAP file: " << input_path << '\n';
        return 1;
    }

    std::array<std::uint8_t, kPcapGlobalHeaderLength> global_header{};
    std::size_t bytes_read = 0;
    if (!readExact(input, global_header.data(), global_header.size(), bytes_read)) {
        std::cerr << "Error: file is too small to contain a complete PCAP header.\n";
        return 1;
    }

    const std::array<std::uint8_t, 4> magic{
        global_header[0], global_header[1], global_header[2], global_header[3]};
    PcapFormat format{};
    if (!identifyPcapFormat(magic, format)) {
        std::cerr << "Error: unsupported PCAP magic number or file format.\n";
        return 1;
    }

    const std::uint16_t major_version = read16(global_header.data() + 4U,
                                               format.byte_order);
    const std::uint16_t minor_version = read16(global_header.data() + 6U,
                                               format.byte_order);
    const std::uint32_t snap_length = read32(global_header.data() + 16U,
                                             format.byte_order);
    const std::uint32_t link_type = read32(global_header.data() + 20U,
                                           format.byte_order);

    if (major_version != 2U || minor_version != 4U) {
        std::cerr << "Error: only classic PCAP version 2.4 is supported (found "
                  << major_version << '.' << minor_version << ").\n";
        return 1;
    }
    if (link_type != kEthernetLinkType) {
        std::cerr << "Error: this parser requires Ethernet link-layer frames "
                  << "(PCAP link type 1).\n";
        return 1;
    }
    if (snap_length == 0U || snap_length > kMaximumRecordLength) {
        std::cerr << "Error: invalid or unsupported PCAP snapshot length.\n";
        return 1;
    }

    std::size_t total_frames = 0;
    std::size_t valid_packets = 0;
    bool malformed_capture_record = false;

    while (true) {
        std::array<std::uint8_t, kPcapRecordHeaderLength> record_header{};
        input.read(reinterpret_cast<char*>(record_header.data()),
                   static_cast<std::streamsize>(record_header.size()));
        const std::size_t record_header_bytes =
            static_cast<std::size_t>(input.gcount());

        if (record_header_bytes == 0U) {
            break; // Clean end of file.
        }
        if (record_header_bytes != record_header.size()) {
            std::cerr << "Warning: incomplete PCAP packet-record header at end of file.\n";
            malformed_capture_record = true;
            break;
        }

        const std::uint32_t captured_length =
            read32(record_header.data() + 8U, format.byte_order);
        const std::uint32_t original_length =
            read32(record_header.data() + 12U, format.byte_order);

        if (captured_length > snap_length ||
            captured_length > kMaximumRecordLength ||
            original_length < captured_length) {
            std::cerr << "Error: invalid packet lengths in PCAP record "
                      << (total_frames + 1U) << ".\n";
            return 1;
        }

        std::vector<std::uint8_t> frame(captured_length);
        input.read(reinterpret_cast<char*>(frame.data()),
                   static_cast<std::streamsize>(frame.size()));
        const std::size_t frame_bytes = static_cast<std::size_t>(input.gcount());
        ++total_frames;

        if (frame_bytes != frame.size()) {
            // The capture file itself ends inside this packet. Count it as skipped.
            std::cerr << "Warning: packet record " << total_frames
                      << " is truncated in the PCAP file; counting it as skipped.\n";
            malformed_capture_record = true;
            break;
        }

        const auto parsed = parseRoCEv2Header(frame.data(), frame.size());
        if (parsed.has_value()) {
            ++valid_packets;
            printPacket(total_frames, *parsed);
        }
    }

    const std::size_t skipped_frames = total_frames - valid_packets;
    std::cout << "\nSummary\n"
              << "-------\n"
              << "Total frames read: " << total_frames << '\n'
              << "Valid RoCEv2 packets parsed: " << valid_packets << '\n'
              << "Skipped/malformed frames: " << skipped_frames << '\n';

    return malformed_capture_record ? 1 : 0;
}
