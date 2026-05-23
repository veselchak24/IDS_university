#pragma once

#include <cstdint>
#include <string>

struct Alert {
  std::string ruleId;
  std::string severity;
  std::string message;
  std::uint64_t ts_us{};
  std::string capture_iface;
  // IPv4 источника для попытки блокировки (big-endian). 0 — не блокировать
  uint32_t blockRemoteIp{};
};
