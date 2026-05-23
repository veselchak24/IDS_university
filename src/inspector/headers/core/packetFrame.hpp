#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

constexpr int kLinkTypeEthernet = 1;  // DLT_EN10MB

struct PacketFrame {
  std::string capture_iface;
  std::uint64_t ts_us{};
  int datalink{kLinkTypeEthernet};
  std::vector<uint8_t> data;
};
