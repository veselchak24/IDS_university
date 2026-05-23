#pragma once

#include "reactions/alert.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

struct ArpTableEntry;

// Локальная подача Ethernet-кадров в движок IDS (без Npcap и без сети)
class IdsLabHarness {
 public:
  IdsLabHarness();
  ~IdsLabHarness();

  void init(const std::string& baseline_path, const std::string& rules_path);
  void feedFrame(const std::vector<std::uint8_t>& ethFrame);
  void advanceTimeUs(std::uint64_t deltaUs);
  void setArpTable(std::vector<ArpTableEntry> entries);
  void clearArpTable();
  std::vector<Alert> drainAlerts();

 private:
  struct Impl;
  std::unique_ptr<Impl> _impl;
};
