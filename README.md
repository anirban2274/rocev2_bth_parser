# RoCEv2 BTH Header Parser

A bounds-safe C++17 command-line utility that reads a classic Ethernet PCAP file and extracts selected telemetry fields from RoCEv2 Base Transport Headers (BTH).

## Features

- Reads classic PCAP 2.4 files directly with `std::ifstream`; no `libpcap` or third-party parsing library is required.
- Recognizes little-endian and big-endian PCAP files with microsecond or nanosecond timestamps.
- Accepts untagged Ethernet frames carrying IPv4 and UDP traffic.
- Filters for IPv4 (`EtherType = 0x0800`), UDP (`Protocol = 17`), and destination UDP port `4791` (`0x12B7`).
- Uses the IPv4 IHL field to locate UDP, so IPv4 options do not break the packet offsets.
- Checks all required frame lengths before reading packet fields.
- Extracts source/destination IPv4 addresses, ECN-CE, OpCode, P_Key, DestQP, and PSN using explicit big-endian conversions.
- Reports total frames, successfully parsed RoCEv2 packets, and skipped/malformed frames.

## Project files

```text
rocev2_bth_parser/
├── bth_parser.hpp
├── bth_parser.cpp
├── main.cpp
├── Makefile
├── rocev2_test.pcap
├── sample_output.txt
└── README.md
```

## Build

Requires a C++17 compiler such as `g++` or `clang++`.

```bash
g++ -std=c++17 -Wall -Wextra -Wpedantic -O2 main.cpp bth_parser.cpp -o bth_parser
```

No additional libraries are needed. Alternatively, run `make` to build using the included Makefile.

## Run

```bash
./bth_parser rocev2_test.pcap
```

The command-line interface also accepts another classic Ethernet PCAP file:

```bash
./bth_parser <path_to_pcap>
```

## Parsing and validation details

The parser uses the following packet layout for an untagged Ethernet / IPv4 / UDP frame. The UDP and BTH offsets are calculated from the IPv4 IHL at runtime rather than assuming a fixed 20-byte IPv4 header.

| Field | Location | Extraction |
|---|---:|---|
| Ethernet EtherType | Frame bytes 12–13 | Must be `0x0800` |
| IPv4 ECN | IPv4 byte 1 | `ecn_ce = ((TOS_or_Traffic_Class & 0x03) == 0x03)` |
| IPv4 protocol | IPv4 byte 9 | Must be `17` (UDP) |
| Source IPv4 | IPv4 bytes 12–15 | Four octets |
| Destination IPv4 | IPv4 bytes 16–19 | Four octets |
| UDP destination port | UDP bytes 2–3 | Must be `4791` (`0x12B7`) |
| BTH OpCode | BTH byte 0 | 8-bit value |
| BTH P_Key | BTH bytes 2–3 | 16-bit big-endian value |
| BTH DestQP | BTH bytes 5–7 | 24-bit big-endian value |
| BTH PSN | BTH bytes 9–11 | 24-bit big-endian value |

A complete BTH is 12 bytes. Frames that do not match the requested protocol/port filters, or do not contain all bytes required to safely extract the fields, are counted as skipped/malformed. Non-initial IPv4 fragments are skipped because they do not begin with a UDP header.

## Sample output

Output produced by running the program against the supplied `rocev2_test.pcap`:

```text
Packet 1: 10.0.0.1 -> 10.0.0.2 | ECN_CE=false | OpCode=0x0A | P_Key=0xFFFF | DestQP=0x001234 | PSN=0x000100
Packet 2: 10.0.0.1 -> 10.0.0.2 | ECN_CE=false | OpCode=0x0A | P_Key=0xFFFF | DestQP=0x001234 | PSN=0x000101
Packet 4: 10.0.0.1 -> 10.0.0.2 | ECN_CE=true | OpCode=0x0A | P_Key=0xFFFF | DestQP=0x001234 | PSN=0x000105
Packet 5: 10.0.0.3 -> 10.0.0.4 | ECN_CE=false | OpCode=0x04 | P_Key=0x8001 | DestQP=0xABCDEF | PSN=0xFFFFFE
Packet 7: 10.0.0.3 -> 10.0.0.4 | ECN_CE=true | OpCode=0x04 | P_Key=0x8001 | DestQP=0xABCDEF | PSN=0xFFFFFF
Packet 9: 10.0.0.3 -> 10.0.0.4 | ECN_CE=false | OpCode=0x04 | P_Key=0x8001 | DestQP=0xABCDEF | PSN=0x000000
Packet 10: 10.0.1.10 -> 10.0.1.11 | ECN_CE=false | OpCode=0x0C | P_Key=0xFFFF | DestQP=0x005678 | PSN=0x000010
Packet 12: 10.0.1.10 -> 10.0.1.11 | ECN_CE=true | OpCode=0x0C | P_Key=0xFFFF | DestQP=0x005678 | PSN=0x000011
Packet 14: 10.0.1.10 -> 10.0.1.11 | ECN_CE=false | OpCode=0x0C | P_Key=0xFFFF | DestQP=0x005678 | PSN=0x000012
Packet 15: 10.0.0.1 -> 10.0.0.2 | ECN_CE=false | OpCode=0x0A | P_Key=0xFFFF | DestQP=0x001234 | PSN=0x000106

Summary
-------
Total frames read: 15
Valid RoCEv2 packets parsed: 10
Skipped/malformed frames: 5
```

## Scope

This implementation follows the assignment's requested Ethernet II / IPv4 / UDP encapsulation and BTH fields. VLAN-tagged Ethernet, IPv6, and non-Ethernet PCAP link types are outside the stated task scope.
